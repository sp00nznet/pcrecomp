/* Synthetic drive-root and overlay lexical-normalization tests. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include "win32hle.h"

/* No guest code: the layer links against an empty dispatch table. */
const recomp_dispatch_entry_t recomp_dispatch_table[] = {{0, 0}};
const uint32_t recomp_dispatch_count = 0;

static int fails;
#define CHECK(label, condition) do { \
    if (!(condition)) { fprintf(stderr, "FAIL %s\n", label); ++fails; } \
} while (0)

static int put_file(const char *path, const char *text) {
    FILE *f = fopen(path, "w");
    if (!f) return 0;
    int ok = fputs(text, f) >= 0;
    return fclose(f) == 0 && ok;
}

int main(void) {
#ifdef _WIN32
    char base[] = "hle-path-root-XXXXXX";
    if (_mktemp_s(base, sizeof base) || mkdir(base, 0700)) { perror("temp directory"); return 2; }
#else
    char tmp[] = "/tmp/hle-path-root-XXXXXX";
    char *base = mkdtemp(tmp);
    if (!base) { perror("mkdtemp"); return 2; }
#endif
    char game[512], dir[520], mod[512], outside[512];
    char game_file[600], mod_file[600], child_file[600], outside_file[600];
    snprintf(game, sizeof game, "%s/game", base);
    snprintf(dir, sizeof dir, "%s/dir", game);
    snprintf(mod, sizeof mod, "%s/mod", base);
    snprintf(outside, sizeof outside, "%s/outside", base);
    snprintf(game_file, sizeof game_file, "%s/file.txt", game);
    snprintf(mod_file, sizeof mod_file, "%s/file.txt", mod);
    snprintf(child_file, sizeof child_file, "%s/child.txt", dir);
    snprintf(outside_file, sizeof outside_file, "%s/outside.txt", outside);
    if (mkdir(game, 0700) || mkdir(dir, 0700) || mkdir(mod, 0700) || mkdir(outside, 0700) ||
        !put_file(game_file, "base") || !put_file(mod_file, "mod") ||
        !put_file(child_file, "child") || !put_file(outside_file, "outside")) {
        perror("synthetic path fixture");
        return 2;
    }

    char mapped[1024], expected[1024], path[1024], overlay_path[1024];
    char *canonical_game = realpath(game, NULL), *canonical_mod = realpath(mod, NULL);
    if (!canonical_game || !canonical_mod) { free(canonical_game); free(canonical_mod); return 2; }
    snprintf(expected, sizeof expected, "%s/file.txt", canonical_game);
    snprintf(mod_file, sizeof mod_file, "%s/file.txt", canonical_mod);
    hle_set_drive('C', game);
    hle_set_overlay(game, mod);

    CHECK("single parent clamps at mapped drive root",
          hle_host_path_base("C:\\..\\file.txt", mapped, sizeof mapped) &&
          !strcmp(mapped, expected));
    CHECK("repeated parent clamps at mapped drive root",
          hle_host_path_base("C:\\..\\..\\file.txt", mapped, sizeof mapped) &&
          !strcmp(mapped, expected));
    CHECK("mixed separators keep drive-root anchor",
          hle_host_path_base("C:/../file.txt", mapped, sizeof mapped) &&
          !strcmp(mapped, expected));
    CHECK("normal in-root parent resolves",
          hle_host_path_base("C:\\dir\\..\\file.txt", mapped, sizeof mapped) &&
          !strcmp(mapped, expected));
    CHECK("missing component canceled by parent is normalized before existence",
          hle_host_path_base("C:\\missing\\..\\file.txt", mapped, sizeof mapped) &&
          !strcmp(mapped, expected));
    CHECK("parent chain cannot climb above drive root",
          hle_host_path_base("C:\\dir\\..\\..\\file.txt", mapped, sizeof mapped) &&
          !strcmp(mapped, expected));

    CHECK("drive path still selects overlay file",
          hle_host_path("C:\\..\\file.txt", path, sizeof path) &&
          !strcmp(path, mod_file));
    snprintf(path, sizeof path, "%s/../outside/outside.txt", canonical_game);
    CHECK("overlay classification rejects lexical path outside its base",
          hle_overlay_of(path, overlay_path, sizeof overlay_path) == -1);
    snprintf(path, sizeof path, "%s/dir/../file.txt", canonical_game);
    CHECK("overlay accepts normalized path still under base",
          hle_overlay_of(path, overlay_path, sizeof overlay_path) == 1 &&
          !strcmp(overlay_path, mod_file));

    /* A new save must be written in the overlay, then found there on read. */
    hle_host_path_for_write("C:\\save.dat", path, sizeof path, 0);
    snprintf(expected, sizeof expected, "%s/save.dat", canonical_mod);
    CHECK("new save goes to the overlay", !strcmp(path, expected));
    if (!strcmp(path, expected)) {
        CHECK("write overlay save", put_file(path, "save"));
        CHECK("read back overlay save", hle_host_path("C:\\save.dat", mapped, sizeof mapped) &&
              !strcmp(mapped, expected));
        CHECK("base has no save", !hle_host_path_base("C:\\save.dat", mapped, sizeof mapped));
        unlink(expected);
    }

#ifdef _WIN32
    /* The host drive is independent of the guest's C: mapping. */
    snprintf(path, sizeof path, "%s/./dir/../file.txt", canonical_game);
    path[0] ^= 0x20;
    CHECK("host drive letter ignores case",
          hle_overlay_of(path, overlay_path, sizeof overlay_path) == 1 &&
          !strcmp(overlay_path, mod_file));
    path[0] = (canonical_game[0] | 0x20) == 'd' ? 'E' : 'D';
    CHECK("same path on another drive is outside the overlay",
          hle_overlay_of(path, overlay_path, sizeof overlay_path) == -1);
    snprintf(path, sizeof path, "%c:file.txt", canonical_game[0]);
    CHECK("drive-relative path is not an absolute host path",
          hle_overlay_of(path, overlay_path, sizeof overlay_path) == -1);
    char root[] = "C:/";
    root[0] = canonical_game[0];
    hle_set_overlay(root, mod);
    CHECK("host drive root is preserved",
          hle_overlay_of(root, overlay_path, sizeof overlay_path) == 1 &&
          !strcmp(overlay_path, canonical_mod));
    snprintf(path, sizeof path, "%s../../file.txt", root);
    CHECK("parent stops at the host drive root",
          hle_overlay_of(path, overlay_path, sizeof overlay_path) == 1 &&
          !strcmp(overlay_path, mod_file));
    hle_set_overlay(game, mod);
#endif

    char cwd[1024];
    int got_cwd = getcwd(cwd, sizeof cwd) != NULL;
    CHECK("save cwd for relative-path case", got_cwd);
    if (got_cwd && chdir(dir) == 0) {
        CHECK("undriven relative parent remains relative to cwd",
              hle_host_path_base("..\\file.txt", mapped, sizeof mapped) &&
              !strcmp(mapped, "../file.txt"));
        CHECK("relative overlay read from a subdirectory",
              hle_host_path("..\\file.txt", mapped, sizeof mapped) && !strcmp(mapped, mod_file));
        CHECK("restore cwd", chdir(cwd) == 0);
    }

    hle_set_overlay(NULL, NULL);
    hle_set_drive('C', NULL);
    unlink(game_file); unlink(mod_file); unlink(child_file); unlink(outside_file);
    rmdir(dir); rmdir(game); rmdir(mod); rmdir(outside); rmdir(base);
    free(canonical_game); free(canonical_mod);
    if (!fails) puts("hle path root selftest: PASS");
    return fails != 0;
}
