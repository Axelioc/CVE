#ifndef PUSFUZZ_PREINCLUDE_H
#define PUSFUZZ_PREINCLUDE_H
#include <stdint.h>
#include <msp430.h>
/* The stock FreeRTOSConfig.h uses TickType_t before portmacro.h is included. */
typedef uint32_t TickType_t;
#endif
