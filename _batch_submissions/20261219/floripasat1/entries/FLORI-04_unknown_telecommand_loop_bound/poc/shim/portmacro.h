#ifndef PUSFUZZ_FREERTOS_PORTMACRO_SHIM_H
#define PUSFUZZ_FREERTOS_PORTMACRO_SHIM_H

/* Host C model: scalar tick and pointer-sized task stacks. */
#include <stdint.h>

typedef uintptr_t StackType_t;
typedef int BaseType_t;
typedef unsigned int UBaseType_t;
typedef uint32_t TickType_t;

#define portMAX_DELAY ((TickType_t)0xffffffffUL)
#define portTICK_PERIOD_MS ((TickType_t)(1000 / configTICK_RATE_HZ))
#define portTICK_RATE_MS portTICK_PERIOD_MS
#define portBYTE_ALIGNMENT 8
#define portSTACK_GROWTH (-1)

#define portDISABLE_INTERRUPTS() ((void)0)
#define portENABLE_INTERRUPTS() ((void)0)
#define portENTER_CRITICAL() ((void)0)
#define portEXIT_CRITICAL() ((void)0)
#define portYIELD() ((void)0)
#define portNOP() ((void)0)

#endif
