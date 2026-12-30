/*
 * win/posix.h - the POSIX that win32hle uses, on Windows (mingw-w64).
 *
 * Force-included into every win32hle and host source on a Windows build
 * (-include posix.h, with win/ on the include path for <sys/mman.h>,
 * <dlfcn.h> and <sys/statvfs.h>). mingw-w64 has pthreads, dirent, usleep,
 * nanosleep and clock_gettime already; this adds the rest. win/posix.c has
 * the bodies.
 */
#pragma once
#ifdef _WIN32
#include <stdlib.h>
#include <stdint.h>
#include <time.h>
#include <io.h>
#include <direct.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/stat.h>

#define O_CLOEXEC 0                          /* every file is binary (posix.c) and none is inherited */
#define mkdir(path, mode) _mkdir(path)
#define timegm _mkgmtime
#define localtime_r(t, tm) (localtime_s((tm), (t)) ? NULL : (tm))
#define gmtime_r(t, tm) (gmtime_s((tm), (t)) ? NULL : (tm))
#define fsync _commit
int hle_win_replace_file(const char *src, const char *dst);   /* nonzero on success */
#define _SC_NPROCESSORS_ONLN 84
long sysconf(int name);
char *realpath(const char *path, char *resolved);   /* '/' separators, NULL if it does not exist */
char *hle_win_getcwd(char *buf, size_t n);          /* '/' separators, as realpath gives */
#define getcwd hle_win_getcwd
int hle_win_font_file(char *path, size_t n, const wchar_t *const *names);  /* first readable file in Fonts, UTF-8 */
#define HLE_HOST_ABS(p) ((p)[0] == '/' || ((p)[0] && (p)[1] == ':'))
ssize_t readlink(const char *path, char *buf, size_t n);   /* "/proc/self/exe" only */

int hle_win_replace(const char *from, const char *to);   /* rename, over a file that is there */
#define HLE_REPLACE_FILE hle_win_replace

#define UTIME_OMIT ((1l << 30) - 2l)
int futimens(int fd, const struct timespec ts[2]);   /* access, write */

/* struct stat's times as timespecs (kernel32_ext.c): mingw has seconds only. */
#define HLE_ST_MTIM(st) (st).st_mtime, 0
#define HLE_ST_ATIM(st) (st).st_atime, 0
#endif
