/* A Sound Blaster Pro on the bus (sb.c): the DSP's 8-bit DMA playback, the 8237 DMA
 * controller and the card's interrupt, and the FM chip (opl3.cpp) at 388h and base+0..3,
 * base+8..9, for a program that drives the card itself or through drivers lifted with it. */
#pragma once

#ifdef __cplusplus
extern "C" {
#endif

/* Puts the card on the bus at `port` (220h) with `irq` (5 or 7) and 8-bit DMA channel `dma`
 * (0-3), and starts its voice in the mixer: call after audio_init. dos32's port reads and
 * writes for the card, the DMA controller and its page registers come here from then on. */
void sb_init(int port, int irq, int dma);

#ifdef __cplusplus
}
#endif
