/*
 * palette8: the display as a 256-colour palette device (native32_palette_device).
 *
 * A Win9x game written for a 256-colour desktop asks GDI about the palette
 * hardware and builds its colours from the answers. On today's 32-bit desktop
 * GetSystemPaletteEntries fails and fills nothing, so a game that copies the
 * system palette's 20 static colours (0-9, 246-255) into its own identity
 * palette, and its DIB sections' colour tables, gets whatever was in its
 * buffer: Afterlife's zones, drawn in the statics' pure green, red, yellow and
 * magenta, came out a gray dither.
 *
 * With native32_palette_device() before native32_bind, the guest's calls below
 * answer as Windows 95 at 256 colours would. The device has a system palette
 * of its own: the 20 static colours, and the middle 236 slots filled by the
 * palette the guest last realized and changed by AnimatePalette on it. The
 * drawing itself is still the real GDI at 32 bits (a blit from an 8-bit DIB
 * section goes through its colour table), and a host that shows the picture
 * itself reads the system palette with native32_system_palette.
 *
 * ponytail: a realized palette maps by identity, entry i to slot i for a
 * 256-entry palette (the 10..245 range only) and in order from slot 10 for a
 * smaller one; no collapsing onto matching colours, no background palettes.
 * That is what identity-palette games (the reason to want this) expect.
 * Included by native32.c; installs itself through native32_redirect.
 */

static PALETTEENTRY g_syspal[256];
static HPALETTE g_realized;               /* the guest's palette in the slots now */
static int g_slot[256];                   /* its entry -> system slot, -1: none */

static const PALETTEENTRY g_statics[20] = {
    {0,0,0}, {128,0,0}, {0,128,0}, {128,128,0}, {0,0,128}, {128,0,128}, {0,128,128}, {192,192,192},
    {192,220,192}, {166,202,240},
    {255,251,240}, {160,160,164}, {128,128,128}, {255,0,0}, {0,255,0}, {255,255,0}, {0,0,255},
    {255,0,255}, {0,255,255}, {255,255,255},
};

static int p8_display(HDC dc) { return GetDeviceCaps(dc, TECHNOLOGY) == DT_RASDISPLAY; }

static int WINAPI p8_GetDeviceCaps(HDC dc, int i) {
    int v = GetDeviceCaps(dc, i);
    if (!p8_display(dc)) return v;          /* a printer's are its own */
    switch (i) {
    case BITSPIXEL: return 8;
    case PLANES: return 1;
    case NUMCOLORS: return 20;
    case SIZEPALETTE: return 256;
    case NUMRESERVED: return 20;
    case COLORRES: return 18;
    case RASTERCAPS: return v | RC_PALETTE;
    }
    return v;
}

static UINT WINAPI p8_GetSystemPaletteEntries(HDC dc, UINT start, UINT n, LPPALETTEENTRY out) {
    (void)dc;
    if (!out) return 256;
    if (start >= 256) return 0;
    if (n > 256 - start) n = 256 - start;
    memcpy(out, g_syspal + start, n * sizeof *out);
    return n;
}

static UINT WINAPI p8_GetSystemPaletteUse(HDC dc) { (void)dc; return SYSPAL_STATIC; }

/* The palette selected into dc goes into the middle slots; returns how many
 * slots changed, as RealizePalette does. */
static UINT WINAPI p8_RealizePalette(HDC dc) {
    HPALETTE h = (HPALETTE)GetCurrentObject(dc, OBJ_PAL);
    PALETTEENTRY e[256];
    UINT changed = 0;
    RealizePalette(dc);
    if (!h || h == (HPALETTE)GetStockObject(DEFAULT_PALETTE)) return 0;
    int n = (int)GetPaletteEntries(h, 0, 256, e);
    for (int i = 0; i < 256; i++) g_slot[i] = -1;
    for (int i = 0; i < n; i++) {
        int s = n == 256 ? i : 10 + i;
        if (s < 10 || s > 245 || (e[i].peFlags & PC_EXPLICIT)) continue;
        g_slot[i] = s;
        if (memcmp(&g_syspal[s], &e[i], 3)) changed++;
        g_syspal[s] = e[i];
        g_syspal[s].peFlags = 0;
    }
    g_realized = h;
    return changed;
}

/* On the realized palette the reserved entries change in the slots at once,
 * as the hardware's did. */
static BOOL WINAPI p8_AnimatePalette(HPALETTE h, UINT start, UINT n, const PALETTEENTRY* pe) {
    PALETTEENTRY e[256];
    BOOL r = AnimatePalette(h, start, n, pe);
    if (h != g_realized || !pe || start >= 256) return r;
    if (n > 256 - start) n = 256 - start;
    GetPaletteEntries(h, start, n, e);
    for (UINT i = 0; i < n; i++) {
        int s = g_slot[start + i];
        if (s >= 0 && (e[i].peFlags & PC_RESERVED)) g_syspal[s] = pe[i], g_syspal[s].peFlags = 0;
    }
    return r;
}

void native32_palette_device(void) {
    for (int i = 0; i < 10; i++) g_syspal[i] = g_statics[i], g_syspal[246 + i] = g_statics[10 + i];
    for (int i = 0; i < 256; i++) g_slot[i] = -1;
    native32_redirect("GetDeviceCaps", (void*)p8_GetDeviceCaps);
    native32_redirect("GetSystemPaletteEntries", (void*)p8_GetSystemPaletteEntries);
    native32_redirect("GetSystemPaletteUse", (void*)p8_GetSystemPaletteUse);
    native32_redirect("RealizePalette", (void*)p8_RealizePalette);
    native32_redirect("AnimatePalette", (void*)p8_AnimatePalette);
}

void native32_system_palette(uint32_t out[256]) {
    for (int i = 0; i < 256; i++)
        out[i] = (uint32_t)g_syspal[i].peRed << 16 | (uint32_t)g_syspal[i].peGreen << 8 | g_syspal[i].peBlue;
}
