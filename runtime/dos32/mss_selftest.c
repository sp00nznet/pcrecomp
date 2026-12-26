/*
 * mss_selftest.c - Miles' samples and the poll chain, with no game and no sound.
 *
 *   clang-cl /I<a folder with compat.h> /I../recomp32 mss_selftest.c
 *
 * compat.h is the host's: it includes windows.h.
 */
#include "mss.c"

RECOMP_HOSTDATA uint32_t g_eax, g_ecx, g_edx, g_esp;
static uint8_t mem[0x20000];
uint8_t* dos32_mem(uint32_t va) { return mem + va; }
void (*dos32_on_poll)(void);
uint32_t dos32_heap_alloc(uint32_t n) { static uint32_t at = 0x1000; uint32_t a = at; at += n; return a; }
uint32_t dos32_call(uint32_t va, int n, const uint32_t* a) { (void)va; (void)n; (void)a; return 0; }

static int voice_rate, alive;
int audio_play_ch(const void* d, uint32_t n, int bits, int s, int ch, int r, int vol, int pan, int loop) {
    (void)d; (void)n; (void)bits; (void)s; (void)ch; (void)vol; (void)pan; (void)loop;
    voice_rate = r;
    return r > 0 ? (alive = 1) : 0;              /* as the mixer: no voice without a rate */
}
int audio_playing(int id) { return id && alive; }
void audio_set(int id, int vol, int pan, int r) { (void)id; (void)vol; (void)pan; if (r > 0) voice_rate = r; }
void audio_master(int vol) { (void)vol; }
void audio_loop(int id, int loop) { (void)id; (void)loop; }
void audio_pause(int id, int paused) { (void)id; (void)paused; }
int audio_queue(int id, const void* d, uint32_t n) { (void)id; (void)d; (void)n; return 0; }
int audio_queued(int id) { (void)id; return 0; }
void audio_stop(int id) { (void)id; alive = 0; }

static int fails;
#define CHECK(x) do { if (!(x)) { printf("FAIL line %d: %s\n", __LINE__, #x); fails++; } } while (0)

static uint32_t call(void (*f)(void (*)(void)), uint32_t a, uint32_t b, uint32_t c) {
    g_esp = 0x1F000;
    ARG(0) = a; ARG(1) = b; ARG(2) = c;
    f(NULL);
    return g_eax;
}

static int titles, others, depth;
static void title(void) { titles++; }
static void (*under)(void);
static void other(void) {                        /* a module that chains itself after ours, as sb.c does */
    others++;
    if (++depth < 10 && under) under();
    depth--;
}

int main(void) {
    /* The title's hook stays, and a second install, with another module on top, makes no ring. */
    dos32_on_poll = title;
    call(mss_install_dig_ini, 0, 0, 0);
    dos32_on_poll(); CHECK(titles == 1);
    under = dos32_on_poll; dos32_on_poll = other;
    call(mss_install_dig_ini, 0, 0, 0);
    dos32_on_poll(); CHECK(titles == 2 && others == 1);

    /* Started at rate 0: plays on, and at the rate that comes; then it ends. */
    uint32_t s = call(mss_allocate_sample, 0, 0, 0);
    call(mss_set_address, s, 0x10000, 100);
    call(mss_set_rate, s, 0, 0);
    call(mss_start, s, 0, 0);
    dos32_on_poll(); CHECK(call(mss_status, s, 0, 0) == SMP_PLAYING);
    call(mss_set_rate, s, 11025, 0); CHECK(voice_rate == 11025);
    alive = 0;
    dos32_on_poll(); CHECK(call(mss_status, s, 0, 0) == SMP_DONE);

    printf(fails ? "mss: %d failed\n" : "mss: ok\n", fails);
    return fails != 0;
}
