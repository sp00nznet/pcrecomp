/*
 * reg32_selftest.c - the private registry's REG_SZ lengths and value list, with no game.
 *
 *   clang-cl reg32_selftest.c advapi32.lib && reg32_selftest
 *
 * Writes reg32_selftest.reg in the current folder; the real registry is not touched.
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
void native32_redirect(const char* name, void* fn) { (void)name; (void)fn; }
#include "reg32.c"

static int fails;
#define CHECK(x) do { if (!(x)) { printf("FAIL line %d: %s\n", __LINE__, #x); fails++; } } while (0)

static HKEY key;
static int stored(DWORD type, const char* data, DWORD size, const char* want, DWORD want_size) {
    char got[64];
    DWORD n = sizeof got, t = 0;
    reg_SetValueExA(key, "v", 0, type, (const BYTE*)data, size);
    return reg_QueryValueExA(key, "v", NULL, &t, (LPBYTE)got, &n) == 0 && t == type && n == want_size && !memcmp(got, want, n);
}

int main(void) {
    const char* file = "reg32_selftest.reg";
    FILE* f = fopen(file, "w");
    if (!f) return 1;
    fprintf(f, "REGEDIT4\n\n[HKEY_CURRENT_USER\\Software\\pcrecomp selftest]\n");
    fclose(f);
    CHECK(native32_registry(file) == 1);
    CHECK(reg_OpenKeyA(HKEY_CURRENT_USER, "Software\\pcrecomp selftest", &key) == 0);

    CHECK(stored(REG_SZ, "C:\\TILT", 8, "C:\\TILT", 8));      /* the right size */
    CHECK(stored(REG_SZ, "C:\\TILT", 7, "C:\\TILT", 8));      /* lstrlen(s) */
    CHECK(stored(REG_SZ, "C:\\TILT", 6, "C:\\TILT", 8));      /* lstrlen(s + 1) */
    CHECK(stored(REG_SZ, "C:\\TILT", 3, "C:\\", 3));          /* cut on purpose */
    CHECK(stored(REG_SZ, "ab\0cd", 6, "ab\0cd", 6));           /* an end inside the size: left alone */
    CHECK(stored(REG_BINARY, "C:\\TILT", 6, "C:\\TIL", 6));    /* not a string */
    CHECK(stored(REG_EXPAND_SZ, "C:\\TILT", 6, "C:\\TIL", 6));

    /* No end at all, and the page after it not there: stored as given, not read past. */
    char* p = VirtualAlloc(NULL, 8192, MEM_RESERVE, PAGE_NOACCESS);
    VirtualAlloc(p, 4096, MEM_COMMIT, PAGE_READWRITE);
    memcpy(p + 4092, "abcd", 4);
    CHECK(stored(REG_SZ, p + 4092, 4, "abcd", 4));
    CHECK(stored(REG_SZ, p + 4092, 3, "abc", 3));

    /* A game that finds its values by listing them (Overboard!). */
    char name[8], data[8];
    DWORD nn = sizeof name, nd = sizeof data, t = 0;
    CHECK(stored(REG_SZ, "x", 2, "x", 2));
    CHECK(reg_SetValueExA(key, "Path", 0, REG_SZ, (const BYTE*)"C:\\", 4) == 0);
    CHECK(reg_EnumValueA(key, 1, name, &nn, NULL, &t, (LPBYTE)data, &nd) == 0);
    CHECK(!strcmp(name, "Path") && nn == 4 && t == REG_SZ && nd == 4 && !strcmp(data, "C:\\"));
    nn = 4, nd = sizeof data;
    CHECK(reg_EnumValueA(key, 1, name, &nn, NULL, &t, (LPBYTE)data, &nd) == ERROR_MORE_DATA);
    nn = sizeof name;
    CHECK(reg_EnumValueA(key, 2, name, &nn, NULL, &t, (LPBYTE)data, &nd) == ERROR_NO_MORE_ITEMS);

    /* A game that deletes its own keys from the leaves up (Test Drive 6). */
    HKEY sub = NULL;
    char leaf[32];
    CHECK(reg_CreateKeyExA(key, "Rendering\\Card", 0, NULL, 0, 0, NULL, &sub, NULL) == 0);
    CHECK(reg_CreateKeyExA(key, "Rendering", 0, NULL, 0, 0, NULL, &sub, NULL) == 0);
    CHECK(reg_SetValueExA(sub, "Rasterizer", 0, REG_SZ, (const BYTE*)"HAL", 4) == 0);
    nn = sizeof leaf;
    CHECK(reg_EnumKeyExA(key, 0, leaf, &nn, NULL, NULL, NULL, NULL) == 0 && !strcmp(leaf, "rendering") && nn == 9);
    CHECK(reg_DeleteKeyA(key, "Rendering") == ERROR_ACCESS_DENIED);
    CHECK(reg_DeleteKeyA(sub, "Card") == 0);
    CHECK(reg_DeleteKeyA(key, "Rendering") == 0);
    nn = sizeof leaf;
    CHECK(reg_EnumKeyExA(key, 0, leaf, &nn, NULL, NULL, NULL, NULL) == ERROR_NO_MORE_ITEMS);
    CHECK(reg_OpenKeyA(key, "Rendering", &sub) == ERROR_FILE_NOT_FOUND);
    CHECK(reg_DeleteKeyA(HKEY_CURRENT_USER, "Software\\pcrecomp selftest") == 0);
    f = fopen(file, "r");                       /* the subtree is still named: the next run's keys are private too */
    CHECK(f && fread(leaf, 1, sizeof leaf, f) > 20);
    if (f) fclose(f);

    remove(file);
    printf("reg32 selftest: %s\n", fails ? "FAILED" : "ok");
    return fails != 0;
}
