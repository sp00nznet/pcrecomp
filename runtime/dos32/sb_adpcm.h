/* Creative Sound Blaster 4-bit ADPCM, unsigned 8-bit output. */
#pragma once

typedef struct {
    int sample, scale;
    unsigned low, pending;
} sb_adpcm4;

/* Command 75h supplies a reference byte. Pass -1 for a 74h continuation. */
static inline void sb_adpcm4_start(sb_adpcm4 *s, int reference)
{
    if (reference >= 0) {
        s->sample = reference;
        s->scale = 0;
    }
    s->pending = 0;
}

/* Read a DMA byte only when no low nibble is pending. */
static inline int sb_adpcm4_next(sb_adpcm4 *s, unsigned byte)
{
    unsigned code = s->pending ? s->low : byte >> 4;
    int magnitude = code & 7;
    int step = 1 << s->scale;
    int delta = magnitude * step + step / 2;
    int sample = s->sample + ((code & 8) ? -delta : delta);
    s->sample = sample < 0 ? 0 : sample > 255 ? 255 : sample;
    if (magnitude >= 5 && s->scale < 3)
        ++s->scale;
    else if (!magnitude && s->scale)
        --s->scale;
    s->low = byte & 15;
    s->pending ^= 1;
    return s->sample;
}
