#ifndef PUSFUZZ_MSP430_SHIM_H
#define PUSFUZZ_MSP430_SHIM_H

/* Host-side subset of the TI MSP430 register/intrinsic interface. */
#include <stdint.h>

#define BIT0 0x0001
#define BIT1 0x0002
#define BIT2 0x0004
#define BIT3 0x0008
#define BIT4 0x0010
#define BIT5 0x0020
#define BIT6 0x0040
#define BIT7 0x0080
#define BIT8 0x0100
#define BIT9 0x0200
#define BITA 0x0400
#define BITB 0x0800
#define BITF 0x8000
#define GIE  0x0008
#define LPM1_bits 0x0010
#define TIMER0_A0_VECTOR 0

#define USCI_B0_BASE 0
#define USCI_B1_BASE 0
#define USCI_B2_BASE 0
#define USCI_A0_BASE 0
#define USCI_A1_BASE 0

extern volatile uint16_t P1OUT, P1DIR, P1IN, P1SEL;
extern volatile uint16_t P4OUT, P4DIR, P4IN, P4SEL;
extern volatile uint16_t P5OUT, P5DIR, P5IN, P5SEL;
extern volatile uint16_t P8OUT, P8DIR, P8IN, P8SEL;
extern volatile uint16_t UCSCTL7, SYSRSTIV;

/* obdh_hal.h supplies dereferenced calibration addresses; the command path
 * never reads them. */

static inline void _disable_interrupt(void) {}
static inline void _enable_interrupt(void) {}
static inline void _nop(void) {}
static inline void __no_operation(void) {}
static inline void __delay_cycles(unsigned long cycles) { (void)cycles; }
static inline void __bis_SR_register(uint16_t bits) { (void)bits; }

#endif
