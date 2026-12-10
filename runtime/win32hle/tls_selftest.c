/*
 * tls_selftest.c - static TLS (hle_set_static_tls): each thread's TIB has
 * fs:[0x2C] pointing at an array whose slot 0 is that thread's own copy of
 * the template, as Windows' loader does for an executable's
 * __declspec(thread) data. A thread that already had its TIB when TLS was set
 * gets it too.
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "win32hle.h"
#include "host.h"

/* No lifted code: an empty dispatch table. */
const recomp_dispatch_entry_t recomp_dispatch_table[] = { { 0, 0 } };
const uint32_t recomp_dispatch_count = 0;

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL: " __VA_ARGS__); printf("\n"); fails++; } } while (0)

static uint32_t tmpl, index_va;

/* This thread's TLS block, through fs:[0x2C] and the index, as lifted code reads it. */
static uint32_t my_block(void) {
    uint32_t slots = MEM32(g_fs_base + 0x2C);
    return slots ? MEM32(slots + 4 * MEM32(index_va)) : 0;
}

static uint32_t other_block;
static void *other(void *arg) {
    (void)arg;
    mach_enter();
    other_block = my_block();
    CHECK(other_block && !memcmp(hle_ptr(other_block), "TLS!\x01\x02\x03\x04", 8), "a new thread's block holds the template");
    CHECK(MEM32(other_block + 8) == 0, "a new thread's zero fill is zero");
    mach_leave();
    return NULL;
}

static uint32_t early_block;
static pthread_mutex_t early_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t early_cond = PTHREAD_COND_INITIALIZER;
static int early_stage;
static void *early(void *arg) {           /* has its TIB before TLS is set */
    (void)arg;
    mach_enter();
    mach_leave();
    pthread_mutex_lock(&early_lock);
    early_stage = 1;
    pthread_cond_broadcast(&early_cond);
    while (early_stage != 2) pthread_cond_wait(&early_cond, &early_lock);
    pthread_mutex_unlock(&early_lock);
    mach_enter();
    early_block = my_block();
    mach_leave();
    return NULL;
}

int main(void) {
    recomp_host_init();
    uint8_t *t = hle_alloc(16), *ix = hle_alloc(4);
    memcpy(t, "TLS!\x01\x02\x03\x04", 8);
    tmpl = hle_va(t), index_va = hle_va(ix);
    MEM32(index_va) = 0x1234;                 /* set by the loader, not the module */

    pthread_t e;
    pthread_create(&e, NULL, early, NULL);
    pthread_mutex_lock(&early_lock);
    while (early_stage != 1) pthread_cond_wait(&early_cond, &early_lock);
    pthread_mutex_unlock(&early_lock);

    hle_set_static_tls(index_va, tmpl, tmpl + 8, 4);
    CHECK(MEM32(index_va) == 0, "the index is the executable's slot, 0");

    mach_enter();
    uint32_t mine = my_block();
    CHECK(mine && !memcmp(hle_ptr(mine), "TLS!\x01\x02\x03\x04", 8), "this thread's block holds the template");
    CHECK(mine != tmpl, "the block is a copy, not the template");
    MEM8(mine) = 'X';
    mach_leave();
    CHECK(MEM8(tmpl) == 'T', "writing a thread's block leaves the template alone");

    pthread_t o;
    pthread_create(&o, NULL, other, NULL);
    pthread_join(o, NULL);
    CHECK(other_block && other_block != mine, "each thread has its own block");

    pthread_mutex_lock(&early_lock);
    early_stage = 2;
    pthread_cond_broadcast(&early_cond);
    pthread_mutex_unlock(&early_lock);
    pthread_join(e, NULL);
    CHECK(early_block && early_block != mine && early_block != other_block &&
          !memcmp(hle_ptr(early_block), "TLS!", 4), "a thread made before TLS was set gets a block when it next runs");

    printf(fails ? "tls selftest: %d FAILED\n" : "tls selftest: ok\n", fails);
    return fails != 0;
}
