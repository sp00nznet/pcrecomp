/* A Sound Blaster Pro or 16 on the bus (sb.c): the DSP's DMA playback, the 8237 DMA
 * controllers and the card's interrupt, and the FM chip (opl3.cpp) at 388h and base+0..3,
 * base+8..9, for a program that drives the card itself or through drivers lifted with it. */
#pragma once

#ifdef __cplusplus
extern "C" {
#endif

/* Puts the card on the bus at `port` (220h) with `irq` (5 or 7) and 8-bit DMA channel `dma`
 * (0-3), and starts its voice in the mixer: call after audio_init. dos32's port reads and
 * writes for the card, the DMA controller and its page registers come here from then on. */
void sb_init(int port, int irq, int dma);
/* The same with a Sound Blaster 16 (DSP 4.05): 16-bit sound on DMA channel `dma16` (5-7, or an 8-bit
 * one). The program's BLASTER then has H and T6: "A220 I5 D1 H5 T6". */
void sb16_init(int port, int irq, int dma, int dma16);

#ifdef __cplusplus
}
#endif
