/*
 * kernel32_ext.c - the KERNEL32 file system and .ini profile shims,
 * on POSIX. Files are file descriptors behind typed handles (host_lite.c);
 * paths go through hle_host_path, so a guest's `DATA\RULES.INI` finds
 * `data/rules.ini` on a case-sensitive disk. Also the directory search
 * (FindFirstFileA), attributes, and the FILETIME/SYSTEMTIME conversions a
 * C runtime's stat and time functions are built on.
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
#include <fcntl.h>
#include <time.h>
#include <dirent.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/mman.h>
#include "win32hle.h"

#ifdef __APPLE__                 /* struct stat's times by their BSD names */
#define st_mtim st_mtimespec
#define st_atim st_atimespec
#endif
#ifndef HLE_ST_MTIM              /* (seconds, nanoseconds); win/posix.h has seconds only */
#define HLE_ST_MTIM(st) (st).st_mtim.tv_sec, (st).st_mtim.tv_nsec
#define HLE_ST_ATIM(st) (st).st_atim.tv_sec, (st).st_atim.tv_nsec
#endif

#define INVALID_HANDLE  0xFFFFFFFFu
#define ERROR_FILE_NOT_FOUND    2u
#define ERROR_PATH_NOT_FOUND    3u
#define ERROR_ACCESS_DENIED     5u
#define ERROR_INVALID_HANDLE    6u
#define ERROR_NO_MORE_FILES    18u
#define ERROR_HANDLE_EOF       38u
#define ERROR_FILE_EXISTS      80u
#define ERROR_ALREADY_EXISTS  183u
#define ERROR_INVALID_FUNCTION  1u

#define FILE_ATTRIBUTE_READONLY  0x01u
#define FILE_ATTRIBUTE_DIRECTORY 0x10u
#define FILE_ATTRIBUTE_ARCHIVE   0x20u
#define FILE_ATTRIBUTE_NORMAL    0x80u

static uint32_t errno_to_win(int e) {
    switch (e) {
    case ENOENT:  return ERROR_FILE_NOT_FOUND;
    case ENOTDIR: return ERROR_PATH_NOT_FOUND;
    case EEXIST:  return ERROR_FILE_EXISTS;
    case EACCES: case EPERM: case EROFS: return ERROR_ACCESS_DENIED;
    default:      return ERROR_INVALID_FUNCTION;
    }
}

/* ---- file objects ---- */
typedef struct { int fd; } hfile;
static void file_closer(void *o) { hfile *f = (hfile *)o; if (f->fd > 2) close(f->fd); free(f); }

/* The standard handles (kernel32_crt.c's GetStdHandle) are 0x11..0x13. */
static int fd_of(uint32_t h) {
    if (h == 0x11u) return 0;
    if (h == 0x12u) return 1;
    if (h == 0x13u) return 2;
    hfile *f = (hfile *)hle_handle_obj(h, HLE_H_FILE);
    return f ? f->fd : -1;
}

int hle_file_fd(uint32_t h) { return fd_of(h); }   /* a file HANDLE's descriptor, for a host (Bink reads the game's) */

static uint32_t new_file(int fd) {
    static int closer_set;
    if (!closer_set) hle_handle_set_closer(HLE_H_FILE, file_closer), closer_set = 1;
    hfile *f = (hfile *)malloc(sizeof *f);
    f->fd = fd;
    uint32_t h = hle_handle_alloc(HLE_H_FILE, f);
    if (!h) { close(fd); free(f); return INVALID_HANDLE; }
    return h;
}

/* Device names a Windows program may open that a host has no file for. */
/* A port is COM1-COM9 or LPT1-LPT9, the whole name before any extension.
 * Matching the prefix alone took any file named Com... for a serial port:
 * Civilization III's credits (complete_credits.txt) and WWII in the
 * Pacific's Commonwealth advisor (commonwealth_all.pcx), which it then
 * used without checking. */
static int is_port(const char *b) {
    return (!strncasecmp(b, "COM", 3) || !strncasecmp(b, "LPT", 3)) && b[3] >= '1' && b[3] <= '9' && (!b[4] || b[4] == '.');
}
static int is_device(const char *p, char *host, size_t n) {
    const char *b = p + strlen(p);
    while (b > p && b[-1] != '\\' && b[-1] != '/' && b[-1] != ':') b--;
    if (!strncmp(p, "\\\\.\\", 4) || is_port(b)) { host[0] = 0; return 1; }
    if (!strcasecmp(b, "NUL")) { snprintf(host, n, "/dev/null"); return 1; }
    if (!strcasecmp(b, "CON")) { snprintf(host, n, "/dev/tty"); return 1; }
    return 0;
}

int hle_filetrace_on;                                   /* a host's switch (its --filetrace) */
int hle_filetrace(void) {
    static int on = -1;
    if (on < 0) on = getenv("HLE_FILETRACE") != NULL;
    return on || hle_filetrace_on;
}

/* CreateFileA(name,access,share,sa,disp,flags,template). access GENERIC_READ
 * 0x80000000, GENERIC_WRITE 0x40000000; disp CREATE_NEW 1, CREATE_ALWAYS 2,
 * OPEN_EXISTING 3, OPEN_ALWAYS 4, TRUNCATE_EXISTING 5. */
static void k_CreateFileA(void) {
    const char *name = ASTR(0);
    uint32_t access = A32(1), disp = A32(4);
    char path[1024];
    int exists = 0;
    if (!name || !*name) { hle_set_last_error(ERROR_PATH_NOT_FOUND); RET(INVALID_HANDLE, 7); }
    if (is_device(name, path, sizeof path)) {
        if (!path[0]) { hle_set_last_error(ERROR_FILE_NOT_FOUND); RET(INVALID_HANDLE, 7); }
        exists = 1;
    } else if ((access & 0x40000000u) || disp == 1 || disp == 2 || disp == 4) {
        /* a write or a create: under a mod's overlay, into the overlay (a file
         * opened to change in place is copied there first) */
        int keep = (access & 0x40000000u) && (disp == 3 || disp == 4);
        struct stat there;
        hle_host_path_for_write(name, path, sizeof path, keep);
        exists = stat(path, &there) == 0;
    } else {
        exists = hle_host_path(name, path, sizeof path);
    }
    int rd = (access & 0x80000000u) || !(access & 0x40000000u), wr = (access & 0x40000000u) != 0;
    int fl = rd && wr ? O_RDWR : wr ? O_WRONLY : O_RDONLY;
    switch (disp) {
    case 1: fl |= O_CREAT | O_EXCL; break;
    case 2: fl |= O_CREAT | O_TRUNC; break;
    case 4: fl |= O_CREAT; break;
    case 5: fl |= O_TRUNC; break;
    default: break;
    }
    struct stat st;
    if (exists && stat(path, &st) == 0 && S_ISDIR(st.st_mode) && !(A32(5) & 0x02000000u)) {
        hle_set_last_error(ERROR_ACCESS_DENIED);    /* a directory, without FILE_FLAG_BACKUP_SEMANTICS */
        RET(INVALID_HANDLE, 7);
    }
    int fd = open(path, fl | O_CLOEXEC, 0644);
    if (hle_filetrace())
        fprintf(stderr, "[file] CreateFileA \"%s\" -> %s %s\n", name, path, fd >= 0 ? "ok" : strerror(errno));
    if (fd < 0) { hle_set_last_error(errno_to_win(errno)); RET(INVALID_HANDLE, 7); }
    if ((fl & O_CREAT) && !exists) hle_path_changed();
    hle_set_last_error(exists && (disp == 2 || disp == 4) ? ERROR_ALREADY_EXISTS : 0);
    RET(new_file(fd), 7);
}

static void k_ReadFile(void) {                           /* (h,buf,n,&read,ovl) */
    int fd = fd_of(A32(0));
    uint8_t *buf = (uint8_t *)APTR(1);
    uint32_t n = A32(2), *pr = (uint32_t *)APTR(3), got = 0;
    if (pr) *pr = 0;
    if (fd < 0) { hle_set_last_error(ERROR_INVALID_HANDLE); RET(0, 5); }
    while (got < n) {
        ssize_t r = read(fd, buf + got, n - got);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        got += (uint32_t)r;
    }
    if (pr) *pr = got;
    RET(1, 5);                                           /* EOF is success with 0 read */
}
static void k_WriteFile(void) {                          /* (h,buf,n,&written,ovl) */
    int fd = fd_of(A32(0));
    const uint8_t *buf = (const uint8_t *)APTR(1);
    uint32_t n = A32(2), *pw = (uint32_t *)APTR(3), put = 0;
    if (pw) *pw = 0;
    if (fd < 0) { hle_set_last_error(ERROR_INVALID_HANDLE); RET(0, 5); }
    while (put < n) {
        ssize_t r = write(fd, buf + put, n - put);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        put += (uint32_t)r;
    }
    if (pw) *pw = put;
    RET(put == n ? 1u : 0u, 5);
}
static void k_SetFilePointer(void) {                     /* (h,dist,&distHigh,method) -> new pos */
    int fd = fd_of(A32(0));
    int64_t dist = (int32_t)A32(1);
    uint32_t *hi = (uint32_t *)APTR(2), method = A32(3);
    if (hi) dist = (int64_t)(((uint64_t)*hi << 32) | A32(1));
    off_t r = fd >= 0 ? lseek(fd, (off_t)dist, method == 1 ? SEEK_CUR : method == 2 ? SEEK_END : SEEK_SET) : -1;
    if (r < 0) { hle_set_last_error(fd < 0 ? ERROR_INVALID_HANDLE : 131u /* NEGATIVE_SEEK */); RET(INVALID_HANDLE, 4); }
    if (hi) *hi = (uint32_t)((uint64_t)r >> 32);
    hle_set_last_error(0);
    RET((uint32_t)r, 4);
}
static void k_SetEndOfFile(void) {
    int fd = fd_of(A32(0));
    off_t pos = fd >= 0 ? lseek(fd, 0, SEEK_CUR) : -1;
    RET(pos >= 0 && ftruncate(fd, pos) == 0 ? 1u : 0u, 1);
}
static void k_FlushFileBuffers(void) { int fd = fd_of(A32(0)); RET(fd >= 0 ? 1u : 0u, 1); }
static void k_GetFileSize(void) {                        /* (h,&high) -> low */
    int fd = fd_of(A32(0));
    uint32_t *hi = (uint32_t *)APTR(1);
    struct stat st;
    if (fd < 0 || fstat(fd, &st) != 0) { hle_set_last_error(ERROR_INVALID_HANDLE); RET(INVALID_HANDLE, 2); }
    if (hi) *hi = (uint32_t)((uint64_t)st.st_size >> 32);
    hle_set_last_error(0);
    RET((uint32_t)st.st_size, 2);
}
/* CloseHandle: any kernel object (its type's closer runs); pseudo-handles and
 * the std handles are not objects and close successfully. */
static void k_CloseHandle(void) {
    uint32_t h = A32(0);
    if (hle_handle_close(h) || h == 0xFFFFFFFFu || h == 0xFFFFFFFEu || (h >= 0x11u && h <= 0x13u)) RET(1, 1);
    hle_set_last_error(ERROR_INVALID_HANDLE);
    RET(0, 1);
}
static void k_GetFileType(void) {
    uint32_t h = A32(0);
    if (h >= 0x11u && h <= 0x13u) RET(isatty(fd_of(h)) ? 2u : 1u, 1);   /* CHAR / DISK */
    RET(hle_handle_obj(h, HLE_H_FILE) ? 1u : 0u, 1);
}

/* ---- FILETIME (100 ns since 1601) and SYSTEMTIME ---- */
#define EPOCH_DIFF 11644473600ull
static uint64_t unix_to_ft(time_t s, long ns) { return ((uint64_t)s + EPOCH_DIFF) * 10000000ull + (uint64_t)ns / 100u; }
static void put_ft(uint32_t at, uint64_t ft) { if (at) MEM32(at) = (uint32_t)ft, MEM32(at + 4) = (uint32_t)(ft >> 32); }
static uint64_t get_ft(uint32_t at) { return at ? (uint64_t)MEM32(at) | (uint64_t)MEM32(at + 4) << 32 : 0; }

static void put_systemtime(uint32_t st, const struct tm *t, int ms) {
    uint16_t *w = (uint16_t *)hle_ptr(st);
    w[0] = (uint16_t)(t->tm_year + 1900), w[1] = (uint16_t)(t->tm_mon + 1), w[2] = (uint16_t)t->tm_wday;
    w[3] = (uint16_t)t->tm_mday, w[4] = (uint16_t)t->tm_hour, w[5] = (uint16_t)t->tm_min;
    w[6] = (uint16_t)t->tm_sec, w[7] = (uint16_t)ms;
}

static void k_GetSystemTime(void) {
    struct timespec ts; struct tm t;
    clock_gettime(CLOCK_REALTIME, &ts);
    gmtime_r(&ts.tv_sec, &t);
    put_systemtime(A32(0), &t, (int)(ts.tv_nsec / 1000000));
    RETV(1);
}
static void k_GetLocalTime(void) {
    struct timespec ts; struct tm t;
    clock_gettime(CLOCK_REALTIME, &ts);
    localtime_r(&ts.tv_sec, &t);
    put_systemtime(A32(0), &t, (int)(ts.tv_nsec / 1000000));
    RETV(1);
}
static void k_GetSystemTimeAsFileTime(void) {
    struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts);
    put_ft(A32(0), unix_to_ft(ts.tv_sec, ts.tv_nsec));
    RETV(1);
}
static void k_FileTimeToSystemTime(void) {               /* (&ft, &st) */
    uint64_t ft = get_ft(A32(0));
    time_t s = (time_t)(ft / 10000000ull - EPOCH_DIFF);
    struct tm t; gmtime_r(&s, &t);
    put_systemtime(A32(1), &t, (int)(ft % 10000000ull / 10000u));
    RET(1, 2);
}
static void k_SystemTimeToFileTime(void) {               /* (&st, &ft) */
    const uint16_t *w = (const uint16_t *)APTR(0);
    struct tm t = { 0 };
    t.tm_year = w[0] - 1900, t.tm_mon = w[1] - 1, t.tm_mday = w[3];
    t.tm_hour = w[4], t.tm_min = w[5], t.tm_sec = w[6];
    time_t s = timegm(&t);
    put_ft(A32(1), unix_to_ft(s, (long)w[7] * 1000000L));
    RET(1, 2);
}
static int32_t tz_bias_s(void) {                         /* local - UTC, seconds */
    time_t now = time(NULL); struct tm t; localtime_r(&now, &t);
#ifdef _WIN32                    /* no tm_gmtoff: local time read as UTC, less now */
    return (int32_t)(timegm(&t) - now);
#else
    return (int32_t)t.tm_gmtoff;
#endif
}
static void k_FileTimeToLocalFileTime(void) { put_ft(A32(1), get_ft(A32(0)) + (int64_t)tz_bias_s() * 10000000); RET(1, 2); }
static void k_LocalFileTimeToFileTime(void) { put_ft(A32(1), get_ft(A32(0)) - (int64_t)tz_bias_s() * 10000000); RET(1, 2); }
static void k_CompareFileTime(void) {
    uint64_t a = get_ft(A32(0)), b = get_ft(A32(1));
    RET(a < b ? 0xFFFFFFFFu : a > b ? 1u : 0u, 2);
}
static void k_DosDateTimeToFileTime(void) {              /* (date, time, &ft) */
    uint32_t d = A32(0) & 0xFFFF, tm_ = A32(1) & 0xFFFF;
    struct tm t = { 0 };
    t.tm_year = (int)(d >> 9) + 80, t.tm_mon = (int)((d >> 5) & 15) - 1, t.tm_mday = (int)(d & 31);
    t.tm_hour = (int)(tm_ >> 11), t.tm_min = (int)((tm_ >> 5) & 63), t.tm_sec = (int)(tm_ & 31) * 2;
    put_ft(A32(2), unix_to_ft(timegm(&t), 0));
    RET(1, 3);
}
static void k_FileTimeToDosDateTime(void) {              /* (&ft, &date, &time) */
    uint64_t ft = get_ft(A32(0));
    time_t s = (time_t)(ft / 10000000ull - EPOCH_DIFF);
    struct tm t; gmtime_r(&s, &t);
    if (A32(1)) MEM16(A32(1)) = (uint16_t)(((t.tm_year - 80) << 9) | ((t.tm_mon + 1) << 5) | t.tm_mday);
    if (A32(2)) MEM16(A32(2)) = (uint16_t)((t.tm_hour << 11) | (t.tm_min << 5) | (t.tm_sec / 2));
    RET(1, 3);
}
static void k_GetTimeZoneInformation(void) {             /* (&TIME_ZONE_INFORMATION) 172 bytes */
    uint8_t *z = (uint8_t *)APTR(0);
    if (z) { memset(z, 0, 172); *(int32_t *)z = -tz_bias_s() / 60; }
    RET(0u, 1);                                          /* TIME_ZONE_ID_UNKNOWN: no DST rule */
}

static void k_GetFileTime(void) {                        /* (h, &create, &access, &write) */
    int fd = fd_of(A32(0));
    struct stat st;
    if (fd < 0 || fstat(fd, &st) != 0) { hle_set_last_error(ERROR_INVALID_HANDLE); RET(0, 4); }
    put_ft(A32(1), unix_to_ft(HLE_ST_MTIM(st)));
    put_ft(A32(2), unix_to_ft(HLE_ST_ATIM(st)));
    put_ft(A32(3), unix_to_ft(HLE_ST_MTIM(st)));
    RET(1, 4);
}
static void k_SetFileTime(void) {                        /* (h, &create, &access, &write) */
    int fd = fd_of(A32(0));
    struct timespec ts[2] = { { 0, UTIME_OMIT }, { 0, UTIME_OMIT } };
    for (int i = 0; i < 2; i++) {
        uint32_t at = A32(2 + i);
        if (!at) continue;
        uint64_t ft = get_ft(at);
        ts[i].tv_sec = (time_t)(ft / 10000000ull - EPOCH_DIFF), ts[i].tv_nsec = (long)(ft % 10000000ull) * 100;
    }
    RET(fd >= 0 && futimens(fd, ts) == 0 ? 1u : 0u, 4);
}

static uint32_t attrs_of(const struct stat *st) {
    uint32_t a = S_ISDIR(st->st_mode) ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_ARCHIVE;
    if (!(st->st_mode & S_IWUSR)) a |= FILE_ATTRIBUTE_READONLY;
    return a;
}
static void k_GetFileInformationByHandle(void) {         /* (h, &BY_HANDLE_FILE_INFORMATION) 52 bytes */
    int fd = fd_of(A32(0));
    uint32_t o = A32(1);
    struct stat st;
    if (fd < 0 || fstat(fd, &st) != 0) { hle_set_last_error(ERROR_INVALID_HANDLE); RET(0, 2); }
    memset(hle_ptr(o), 0, 52);
    MEM32(o) = attrs_of(&st);
    put_ft(o + 4, unix_to_ft(HLE_ST_MTIM(st)));
    put_ft(o + 12, unix_to_ft(HLE_ST_ATIM(st)));
    put_ft(o + 20, unix_to_ft(HLE_ST_MTIM(st)));
    MEM32(o + 28) = (uint32_t)st.st_dev;
    MEM32(o + 32) = (uint32_t)((uint64_t)st.st_size >> 32), MEM32(o + 36) = (uint32_t)st.st_size;
    MEM32(o + 40) = (uint32_t)st.st_nlink;
    MEM32(o + 44) = (uint32_t)((uint64_t)st.st_ino >> 32), MEM32(o + 48) = (uint32_t)st.st_ino;
    RET(1, 2);
}

static void k_GetFileAttributesA(void) {
    char path[1024];
    struct stat st;
    if (!hle_host_path(ASTR(0), path, sizeof path) || stat(path, &st) != 0) {
        hle_set_last_error(ERROR_FILE_NOT_FOUND);
        RET(0xFFFFFFFFu, 1);
    }
    RET(attrs_of(&st), 1);
}
static void k_SetFileAttributesA(void) { char path[1024]; RET(hle_host_path(ASTR(0), path, sizeof path) ? 1u : 0u, 2); }
static void k_CreateDirectoryA(void) {
    char path[1024];
    hle_host_path_for_write(ASTR(0), path, sizeof path, 0);
    if (mkdir(path, 0755) == 0) { hle_path_changed(); RET(1, 2); }
    hle_set_last_error(errno == EEXIST ? ERROR_ALREADY_EXISTS : errno_to_win(errno));
    RET(0, 2);
}
static void k_RemoveDirectoryA(void) {
    char path[1024];
    hle_host_path(ASTR(0), path, sizeof path);
    if (rmdir(path) == 0) { hle_path_changed(); RET(1, 1); }
    hle_set_last_error(errno_to_win(errno));
    RET(0, 1);
}
static void k_DeleteFileA(void) {
    char path[1024];
    if (hle_host_path(ASTR(0), path, sizeof path) && unlink(path) == 0) { hle_path_changed(); RET(1, 1); }
    hle_set_last_error(ERROR_FILE_NOT_FOUND);
    RET(0, 1);
}
static void k_MoveFileA(void) {
    char a[1024], b[1024];
    hle_host_path(ASTR(0), a, sizeof a);
    hle_host_path(ASTR(1), b, sizeof b);
    if (rename(a, b) == 0) { hle_path_changed(); RET(1, 2); }
    hle_set_last_error(errno_to_win(errno));
    RET(0, 2);
}
static void k_CopyFileA(void) {                          /* (src, dst, failIfExists) */
    char a[1024], b[1024];
    int ok = 0;
    hle_host_path(ASTR(0), a, sizeof a);
    int dst_exists = hle_host_path(ASTR(1), b, sizeof b);
    hle_host_path_for_write(ASTR(1), b, sizeof b, 0);
    if (A32(2) && dst_exists) { hle_set_last_error(ERROR_FILE_EXISTS); RET(0, 3); }
    int in = open(a, O_RDONLY | O_CLOEXEC), out = in >= 0 ? open(b, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644) : -1;
    if (out >= 0) hle_path_changed();
    if (in >= 0 && out >= 0) {
        char buf[65536];
        ssize_t r;
        ok = 1;
        while ((r = read(in, buf, sizeof buf)) > 0)
            if (write(out, buf, (size_t)r) != r) { ok = 0; break; }
    }
    if (in >= 0) close(in);
    if (out >= 0) close(out);
    if (!ok) hle_set_last_error(ERROR_FILE_NOT_FOUND);
    RET((uint32_t)ok, 3);
}

/* ---- FindFirstFileA / FindNextFileA ---- */
/* A directory search: the matching names, read at FindFirstFileA and handed
 * out in NTFS's order, by name without case (a game's load dialog
 * preselects the first; Linux's own order is the directory's). Under a mod's
 * overlay the overlay's names come with the game's, the overlay's copy of a
 * name winning. */
typedef struct { char name[260]; int base; } found_t;
typedef struct {
    DIR *d, *base;
    char dir[1024], base_dir[1024], mask[260];
    int dots;
    found_t *names;
    int n, at;
} hfind;
static void find_closer(void *o) {
    hfind *f = (hfind *)o;
    if (f->d) closedir(f->d);
    if (f->base) closedir(f->base);
    free(f->names);
    free(f);
}
static int by_name(const void *a, const void *b) {
    const char *x = ((const found_t *)a)->name, *y = ((const found_t *)b)->name;
    int dx = !strcmp(x, ".") ? 0 : !strcmp(x, "..") ? 1 : 2, dy = !strcmp(y, ".") ? 0 : !strcmp(y, "..") ? 1 : 2;
    return dx != dy ? dx - dy : strcasecmp(x, y);
}

/* Windows wildcard match, without case: * any run, ? one character; "*.*"
 * matches a name with no dot too. */
static int wild(const char *m, const char *s) {
    if (!strcmp(m, "*.*") || !strcmp(m, "*")) return 1;
    for (; *m; m++, s++) {
        if (*m == '*') {
            while (m[1] == '*') m++;
            if (!m[1]) return 1;
            for (; *s; s++) if (wild(m + 1, s)) return 1;
            return !strcmp(m + 1, ".*") || !strcmp(m + 1, ".");
        }
        if (!*s) return !strcmp(m, ".*") || !strcmp(m, ".");
        if (*m != '?' && (*m | 0x20) != (*s | 0x20) && *m != *s) return 0;
    }
    return !*s;
}

/* WIN32_FIND_DATAA: attrs, 3 FILETIMEs, size high/low, 2 reserved,
 * cFileName[260], cAlternateFileName[14]: 320 bytes. */
static void fill_find(uint32_t o, const char *dir, const char *name) {
    char full[1300];
    struct stat st;
    snprintf(full, sizeof full, "%s/%s", dir, name);
    memset(hle_ptr(o), 0, 320);
    if (stat(full, &st) == 0) {
        MEM32(o) = attrs_of(&st);
        put_ft(o + 4, unix_to_ft(HLE_ST_MTIM(st)));
        put_ft(o + 12, unix_to_ft(HLE_ST_ATIM(st)));
        put_ft(o + 20, unix_to_ft(HLE_ST_MTIM(st)));
        MEM32(o + 28) = (uint32_t)((uint64_t)st.st_size >> 32), MEM32(o + 32) = (uint32_t)st.st_size;
    }
    strncpy((char *)hle_ptr(o + 44), name, 259);
}

static int listed(const hfind *f, const char *name) {
    for (int i = 0; i < f->n; i++)
        if (!strcasecmp(f->names[i].name, name)) return 1;
    return 0;
}
static void list_dir(hfind *f, DIR *d, int base) {
    struct dirent *e;
    while (d && (e = readdir(d))) {
        int dot = !strcmp(e->d_name, ".") || !strcmp(e->d_name, "..");
        if ((dot && (!f->dots || base)) || !wild(f->mask, e->d_name) || (base && listed(f, e->d_name))) continue;
        if (f->n % 64 == 0) f->names = (found_t *)realloc(f->names, sizeof *f->names * (size_t)(f->n + 64));
        snprintf(f->names[f->n].name, sizeof f->names[0].name, "%s", e->d_name);
        f->names[f->n++].base = base;
    }
}
static int find_next(hfind *f, uint32_t out) {
    if (f->at >= f->n) return 0;
    found_t *e = &f->names[f->at++];
    fill_find(out, e->base ? f->base_dir : f->dir, e->name);
    return 1;
}

static void k_FindFirstFileA(void) {                     /* (pattern, &data) */
    static int closer_set;
    if (!closer_set) hle_handle_set_closer(HLE_H_FIND, find_closer), closer_set = 1;
    const char *pat = ASTR(0);
    const char *sl = pat ? pat + strlen(pat) : NULL;
    if (!pat) RET(INVALID_HANDLE, 2);
    while (sl > pat && sl[-1] != '\\' && sl[-1] != '/' && sl[-1] != ':') sl--;
    hfind *f = (hfind *)calloc(1, sizeof *f);
    char gdir[1024];
    snprintf(gdir, sizeof gdir, "%.*s", (int)(sl - pat), pat);
    if (!gdir[0]) snprintf(gdir, sizeof gdir, ".");
    hle_host_path_base(gdir, f->dir, sizeof f->dir);
    /* A directory the overlay has: its files listed, then the game's own
     * (where the game has the directory too). One only the overlay has,
     * such as a saves folder the game made, is listed all the same. */
    char overlay_dir[1024];
    if (hle_overlay_of(f->dir, overlay_dir, sizeof overlay_dir) == 1) {
        if ((f->base = opendir(f->dir))) snprintf(f->base_dir, sizeof f->base_dir, "%s", f->dir);
        snprintf(f->dir, sizeof f->dir, "%s", overlay_dir);
    }
    snprintf(f->mask, sizeof f->mask, "%s", sl);
    f->dots = strchr(f->mask, '*') || strchr(f->mask, '?');
    /* no wildcard: the one name, found without case */
    if (!f->dots) {
        char one[1024];
        struct stat st;
        if (hle_host_path(pat, one, sizeof one) && stat(one, &st) == 0) {
            char *b = strrchr(one, '/');                 /* the overlay's or the game's, wherever it is */
            if (b) *b = 0;
            fill_find(A32(1), b ? (one[0] ? one : "/") : ".", b ? b + 1 : one);
            uint32_t h = hle_handle_alloc(HLE_H_FIND, f);
            RET(h ? h : INVALID_HANDLE, 2);
        }
        free(f);
        if (hle_filetrace()) fprintf(stderr, "[file] FindFirstFileA \"%s\": not found\n", pat);
        hle_set_last_error(ERROR_FILE_NOT_FOUND);
        RET(INVALID_HANDLE, 2);
    }
    f->d = opendir(f->dir);
    list_dir(f, f->d, 0);
    list_dir(f, f->base, 1);
    if (f->n) qsort(f->names, (size_t)f->n, sizeof *f->names, by_name);
    if (!find_next(f, A32(1))) {
        find_closer(f);
        if (hle_filetrace()) fprintf(stderr, "[file] FindFirstFileA \"%s\": not found\n", pat);
        hle_set_last_error(ERROR_FILE_NOT_FOUND);
        RET(INVALID_HANDLE, 2);
    }
    if (hle_filetrace()) fprintf(stderr, "[file] FindFirstFileA \"%s\" in %s\n", pat, f->dir);
    uint32_t h = hle_handle_alloc(HLE_H_FIND, f);
    RET(h ? h : INVALID_HANDLE, 2);
}
static void k_FindNextFileA(void) {
    hfind *f = (hfind *)hle_handle_obj(A32(0), HLE_H_FIND);
    if (f && find_next(f, A32(1))) RET(1, 2);
    hle_set_last_error(ERROR_NO_MORE_FILES);
    RET(0, 2);
}
static void k_FindClose(void) { RET(hle_handle_close(A32(0)) ? 1u : 0u, 1); }

/* ---- disks and volumes ---- */
static void k_GetDiskFreeSpaceA(void) {                  /* (root, &spc, &bps, &free, &total) */
    /* At most 2 GB free: a 1990s game multiplies these in 32 bits. */
    if (A32(1)) MEM32(A32(1)) = 8;
    if (A32(2)) MEM32(A32(2)) = 512;
    if (A32(3)) MEM32(A32(3)) = 0x7FFFFu;
    if (A32(4)) MEM32(A32(4)) = 0xFFFFFu;
    RET(1, 5);
}
/* Checked before any guest output is written: Windows reports byte counts. */
static int disk_mul_u64(uint64_t a, uint64_t b, uint64_t *out) {
    if (a && b > UINT64_MAX / a) return 0;
    *out = a * b; return 1;
}

static void k_GetDiskFreeSpaceExA(void) {
    const char *guest = ASTR(0);
    uint32_t outputs[3] = { A32(1), A32(2), A32(3) };
    char current[1024], guest_current[1024], root[4], host[1024];
    for (int i = 0; i < 3; ++i)
        if (outputs[i] && outputs[i] > UINT32_MAX - 7u) {
            hle_set_last_error(87u); RET(0, 4);
        }
    if (!guest) {
        if (!getcwd(current, sizeof current)) { hle_set_last_error(errno_to_win(errno)); RET(0, 4); }
        hle_guest_path(current, guest_current, sizeof guest_current);
        if (!guest_current[0] || guest_current[1] != ':') { hle_set_last_error(120u); RET(0, 4); }
        root[0] = guest_current[0]; root[1] = ':'; root[2] = '\\'; root[3] = 0; guest = root;
    }
    if ((guest[0] == '\\' || guest[0] == '/') &&
        (guest[1] == '\\' || guest[1] == '/')) {
        hle_set_last_error(120u); RET(0, 4); /* UNC not supported */
    }
    host[0] = 0;
    if (!hle_host_path_base(guest, host, sizeof host)) {
        hle_set_last_error(ERROR_PATH_NOT_FOUND); RET(0, 4);
    }
    struct stat st;
    if (stat(host, &st) != 0) { hle_set_last_error(errno_to_win(errno)); RET(0, 4); }
    if (!S_ISDIR(st.st_mode)) { hle_set_last_error(267u); RET(0, 4); }
    struct statvfs info;
    if (statvfs(host, &info) != 0) { hle_set_last_error(errno_to_win(errno)); RET(0, 4); }
    uint64_t unit = info.f_frsize ? info.f_frsize : info.f_bsize;
    uint64_t values[3];
    if (!unit || !disk_mul_u64(unit, info.f_bavail, &values[0]) ||
        !disk_mul_u64(unit, info.f_blocks, &values[1]) ||
        !disk_mul_u64(unit, info.f_bfree, &values[2])) {
        hle_set_last_error(534u); RET(0, 4);
    }
    for (int i = 0; i < 3; ++i) if (outputs[i]) memcpy(hle_ptr(outputs[i]), &values[i], 8);
    RET(1, 4);
}

static void k_GetVolumeInformationA(void) {              /* (root, name, nameN, &serial, &maxComp, &flags, fs, fsN) */
    char *name = ASTR(1), *fs = ASTR(6);
    if (name && A32(2)) snprintf(name, A32(2), "%s", "HLE");
    if (A32(3)) MEM32(A32(3)) = 0x1234ABCDu;
    if (A32(4)) MEM32(A32(4)) = 255;
    if (A32(5)) MEM32(A32(5)) = 0x3u;                    /* case-sensitive search, case-preserved names */
    if (fs && A32(7)) snprintf(fs, A32(7), "%s", "NTFS");
    RET(1, 8);
}
/* DRIVE_FIXED for a mapped drive (and Z:), DRIVE_NO_ROOT_DIR otherwise: so a
 * scan for a CD-ROM finds none. */
static void k_GetDriveTypeA(void) {
    const char *r = ASTR(0);
    char path[16], host[1024];
    if (!r || !*r) RET(3u, 1);
    snprintf(path, sizeof path, "%c:\\", r[0]);
    RET(hle_host_path(path, host, sizeof host) && host[0] ? 3u : 1u, 1);
}

/* ---- .ini profiles ----
 * Hellbender writes its settings on every exit. Appending a fresh [section]
 * for each write made the file grow and left the first value unchanged.
 * Readers and writer agree on the first key in the first matching section.
 * Keep the original bytes outside the edit, including comments and CRLF. */
typedef struct {
    const char *section, *next, *insert;   /* section bounds and end of its last nonblank line */
    const char *line, *after;             /* whole key line, including its newline */
    const char *value, *end;              /* just the value, without surrounding space */
} ini_pos;

static const char *ini_skip(const char *b, const char *e) {
    while (b < e && (*b == ' ' || *b == '\t')) ++b;
    return b;
}
static const char *ini_trim(const char *b, const char *e) {
    while (e > b && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' || e[-1] == '\n')) --e;
    return e;
}
static int ini_same(const char *b, const char *e, const char *name) {
    b = ini_skip(b, e);
    e = ini_trim(b, e);
    const char *end = name + strlen(name);
    name = ini_skip(name, end);
    return e - b == ini_trim(name, end) - name && !strncasecmp(b, name, (size_t)(e - b));
}
static ini_pos ini_find(const char *text, const char *sec, const char *key) {
    ini_pos p = {0};
    const char *b = text;
    while (*b) {
        const char *line = b;
        const char *nl = strchr(b, '\n');
        b = nl ? nl + 1 : b + strlen(b);
        const char *s = ini_skip(line, b), *e = ini_trim(s, b);
        if (s == e) continue;
        if (*s == '[') {
            const char *stop = memchr(s, ']', (size_t)(e - s));
            if (!stop) continue;
            if (p.section) { p.next = line; break; }
            if (ini_same(s + 1, stop, sec)) p.section = line, p.insert = b;
        } else if (p.section) {
            p.insert = b;
            if (!key || *s == ';') continue;
            const char *eq = memchr(s, '=', (size_t)(e - s));
            if (eq && ini_same(s, eq, key)) {
                p.line = line, p.after = b;
                p.value = ini_skip(eq + 1, e), p.end = e;
                break;
            }
        }
    }
    if (!p.next) p.next = b;
    return p;
}

/* Only a missing file can start out empty. Never replace a file after a
 * partial read, or treat a binary or UTF-16 profile as a short ANSI one
 * (a reader still gets what comes before the first NUL). */
static char *ini_load(const char *file, int create) {
    char path[1024];
    hle_host_path(file, path, sizeof path);
    FILE *f = fopen(path, "rb");
    if (!f) return create && errno == ENOENT ? calloc(1, 1) : NULL;
    long n = fseek(f, 0, SEEK_END) ? -1 : ftell(f);
    char *t = n >= 0 ? malloc((size_t)n + 1) : NULL;
    if (t) {
        rewind(f);
        if (fread(t, 1, (size_t)n, f) != (size_t)n || ferror(f) || (create && memchr(t, 0, (size_t)n))) {
            free(t);
            errno = EIO;
            t = NULL;
        } else t[n] = 0;
    }
    fclose(f);
    return t;
}
static uint32_t ini_get(const char *file, const char *sec, const char *key,
                        const char *def, char *out, size_t size) {
    if (!out || !size) return 0;
    char *t = file && sec && key ? ini_load(file, 0) : NULL;
    ini_pos p = {0};
    if (t) p = ini_find(t, sec, key);
    const char *v = p.value ? p.value : def;
    size_t n = p.value ? (size_t)(p.end - v) : strlen(def);
    if (p.value && n >= 2 && (*v == '"' || *v == '\'') && v[n - 1] == *v) ++v, n -= 2;
    if (n >= size) n = size - 1;
    memmove(out, v, n);
    out[n] = 0;
    free(t);
    return (uint32_t)n;
}
static void k_GetPrivateProfileStringA(void) {           /* (sec,key,def,buf,size,file) */
    const char *def = ASTR(2);
    RET(ini_get(ASTR(5), ASTR(0), ASTR(1), def ? def : "", ASTR(3), A32(4)), 6);
}
static void k_GetPrivateProfileIntA(void) {              /* (sec,key,def,file) */
    char buf[64];
    RET(ini_get(ASTR(3), ASTR(0), ASTR(1), "", buf, sizeof buf) ? (uint32_t)atoi(buf) : A32(2), 4);
}

#ifndef HLE_REPLACE_FILE
#define HLE_REPLACE_FILE(from, to) rename(from, to)   /* win/posix.h supplies the Windows equivalent */
#endif
static int ini_update(const char *file, const char *sec, const char *key, const char *val, const char *t) {
    ini_pos p = ini_find(t, sec, key);
    const char *from, *to;
    if (!key) {
        if (!p.section) return 1;
        from = p.section, to = p.next;
    } else if (!val) {
        if (!p.line) return 1;
        from = p.line, to = p.after;
    } else if (p.value) {
        from = p.value, to = p.end;
        if ((size_t)(to - from) == strlen(val) && !memcmp(from, val, strlen(val))) return 1;
    } else from = to = p.section ? p.insert : t + strlen(t);

    /* Read through the overlay first. Build the replacement beside its
     * destination so a failed write leaves the visible file untouched. */
    char path[1024], tmp[1040];
    hle_host_path_for_write(file, path, sizeof path, 0);
    if (!*path) { errno = ENOENT; return 0; }
    /* A link is written through, not replaced: the file it names is. */
    char *real = realpath(path, NULL);
    if (real && strlen(real) < sizeof path) strcpy(path, real);
    free(real);
#ifndef _WIN32
    struct stat st;
    int exists = lstat(path, &st) == 0;
    if (exists && !S_ISREG(st.st_mode)) { errno = EACCES; return 0; }
    if (exists && access(path, W_OK)) return 0;
#endif
    snprintf(tmp, sizeof tmp, "%s.XXXXXX", path);
    int fd = mkstemp(tmp);
    if (fd < 0) return 0;
#ifndef _WIN32
    if (exists && fchmod(fd, st.st_mode & 0777)) { close(fd); remove(tmp); return 0; }
#endif
    FILE *f = fdopen(fd, "wb");
    if (!f) { close(fd); remove(tmp); return 0; }
    size_t len = (size_t)(from - t);
    int ok = fwrite(t, 1, len, f) == len;
    if (key && val) {
        if (p.value) ok &= fputs(val, f) >= 0;
        else {
            const char *nl = !*t || strstr(t, "\r\n") ? "\r\n" : "\n";
            if (len && from[-1] != '\n') ok &= fputs(nl, f) >= 0;
            if (!p.section) ok &= fprintf(f, "[%s]%s", sec, nl) >= 0;
            ok &= fprintf(f, "%s=%s%s", key, val, nl) >= 0;
        }
    }
    ok &= fputs(to, f) >= 0;
    if (fclose(f) || !ok || HLE_REPLACE_FILE(tmp, path)) {
        int err = errno;
        remove(tmp);
        errno = err;
        return 0;
    }
    hle_path_changed();
    return 1;
}
static void k_WritePrivateProfileStringA(void) {         /* (sec,key,val,file) */
    const char *sec = ASTR(0), *key = ASTR(1), *val = ASTR(2), *file = ASTR(3);
    if (!sec || !file) RET(0, 4);                       /* no profile cache to flush */
    char *t = ini_load(file, 1);
    int ok = t && ini_update(file, sec, key, val, t);
    if (!ok) hle_set_last_error(errno_to_win(errno));
    free(t);
    RET(ok, 4);
}

/* ---- the Win16 _l* file family (an HFILE is our file HANDLE) ---- */
static uint32_t lopen_common(const char *name, int fl, int create) {
    char path[1024];
    /* a write goes to a mod's overlay, as CreateFileA's does */
    if (create || fl != O_RDONLY) hle_host_path_for_write(name, path, sizeof path, !create);
    else hle_host_path(name, path, sizeof path);
    int fd = open(path, fl | O_CLOEXEC | (create ? (O_CREAT | O_TRUNC) : 0), 0644);
    if (create && fd >= 0) hle_path_changed();
    if (hle_filetrace()) fprintf(stderr, "[file] _lopen \"%s\" -> %s %s\n", name, path, fd >= 0 ? "ok" : strerror(errno));
    if (fd < 0) { hle_set_last_error(errno_to_win(errno)); return INVALID_HANDLE; }
    return new_file(fd);
}
static void k__lopen(void) {                             /* (path, mode) OF_READ 0 / OF_WRITE 1 / OF_READWRITE 2 */
    uint32_t m = A32(1);
    RET(lopen_common(ASTR(0), m == 1 ? O_WRONLY : m == 2 ? O_RDWR : O_RDONLY, 0), 2);
}
static void k__lcreat(void) { RET(lopen_common(ASTR(0), O_RDWR, 1), 2); }   /* (path, attr) */
static void k__lread(void) {
    int fd = fd_of(A32(0)); if (fd < 0) RET(INVALID_HANDLE, 3);
    ssize_t r = read(fd, APTR(1), A32(2));
    RET(r < 0 ? INVALID_HANDLE : (uint32_t)r, 3);
}
static void k__lwrite(void) {
    int fd = fd_of(A32(0)); if (fd < 0) RET(INVALID_HANDLE, 3);
    ssize_t w = write(fd, APTR(1), A32(2));
    RET(w < 0 ? INVALID_HANDLE : (uint32_t)w, 3);
}
static void k__lclose(void) { hle_handle_close(A32(0)); RET(0, 1); }
static void k__llseek(void) {                            /* (hf, off, origin) */
    int fd = fd_of(A32(0)); if (fd < 0) RET(INVALID_HANDLE, 3);
    int o = (int)A32(2);
    off_t p = lseek(fd, (int32_t)A32(1), o == 1 ? SEEK_CUR : o == 2 ? SEEK_END : SEEK_SET);
    RET(p < 0 ? INVALID_HANDLE : (uint32_t)p, 3);
}

/* OpenFile(name, &OFSTRUCT, style): the Win16 open, still in KERNEL32. The
 * mode is the low two bits as for _lopen; OF_CREATE makes the file, OF_EXIST
 * opens and closes it, OF_DELETE removes it, OF_PARSE only fills the
 * OFSTRUCT. It answers an HFILE, or HFILE_ERROR with the error in nErrCode. */
#define OF_PARSE  0x0100u
#define OF_DELETE 0x0200u
#define OF_CREATE 0x1000u
#define OF_EXIST  0x4000u
static void k_OpenFile(void) {
    const char *name = ASTR(0);
    uint8_t *of = (uint8_t *)APTR(1);
    uint32_t style = A32(2), m = style & 3, h;
    char path[1024];
    if (of) {                                            /* cBytes, fFixedDisk, nErrCode, reserved, szPathName[128] */
        memset(of, 0, 136);
        of[0] = 136, of[1] = 1;
        snprintf((char *)of + 8, 128, "%s", name ? name : "");
    }
    if (!name) RET(INVALID_HANDLE, 3);
    if (style & OF_PARSE) RET(0, 3);
    if (style & OF_DELETE) {
        hle_host_path(name, path, sizeof path);
        RET(unlink(path) == 0 ? 1u : INVALID_HANDLE, 3);
    }
    h = lopen_common(name, (style & OF_CREATE) ? O_RDWR : m == 1 ? O_WRONLY : m == 2 ? O_RDWR : O_RDONLY,
                     (style & OF_CREATE) != 0);
    if (h == INVALID_HANDLE) {
        if (of) { uint16_t e = (uint16_t)hle_get_last_error(); memcpy(of + 2, &e, 2); }
        RET(INVALID_HANDLE, 3);
    }
    if (style & OF_EXIST) { hle_handle_close(h); RET(1, 3); }
    RET(h, 3);
}

/* GetFullPathNameA(name, buflen, buf, &filePart): a lexical absolute path (no
 * disk access). Relative names are taken against the current directory; the
 * result keeps whatever separators it had, which hle_path matches on either. */
static void k_GetFullPathNameA(void) {
    const char *name = ASTR(0);
    char abs[1024];
    if (name && (name[0] == '/' || name[0] == '\\' || (name[0] && name[1] == ':')))
        snprintf(abs, sizeof abs, "%s", name);
    else { char cwd[768]; if (!getcwd(cwd, sizeof cwd)) cwd[0] = 0; snprintf(abs, sizeof abs, "%s/%s", cwd, name ? name : ""); }
    char *buf = ASTR(2); uint32_t n = A32(1);
    if (buf && n) { strncpy(buf, abs, n - 1); buf[n - 1] = 0; }
    if (A32(3) && buf) {
        char *bs = strrchr(buf, '\\'), *fs = strrchr(buf, '/'), *p = bs > fs ? bs : fs;
        MEM32(A32(3)) = hle_va(p ? p + 1 : buf);
    }
    RET(buf ? (uint32_t)strlen(buf) : (uint32_t)strlen(abs), 4);
}

/* ---- file mappings ----
 * CreateFileMappingA keeps the file (a dup of its descriptor) or, for
 * INVALID_HANDLE_VALUE, only a size: anonymous shared memory. MapViewOfFile
 * mmaps it; a 32-bit host's address is the guest's. The views are
 * remembered so UnmapViewOfFile knows their length. */
typedef struct { int fd; uint64_t size; int writable; } hmapping;
static void mapping_closer(void *p) { hmapping *m = (hmapping *)p; if (m->fd >= 0) close(m->fd); free(m); }
static void k_CreateFileMappingA(void) {                 /* (hFile, sa, protect, sizeHigh, sizeLow, name) */
    static int closer_set;
    if (!closer_set) hle_handle_set_closer(HLE_H_MAPPING, mapping_closer), closer_set = 1;
    uint32_t file = A32(0), protect = A32(2);
    uint64_t size = (uint64_t)A32(3) << 32 | A32(4);
    int fd = -1;
    if (file != INVALID_HANDLE) {
        int f = fd_of(file);
        struct stat st;
        if (f < 0 || fstat(f, &st) != 0) { hle_set_last_error(6); RET(0, 6); }   /* ERROR_INVALID_HANDLE */
        if (!size) size = (uint64_t)st.st_size;
        fd = dup(f);
    }
    if (!size) { hle_set_last_error(1006); RET(0, 6); }    /* ERROR_FILE_INVALID: an empty file */
    hmapping *m = (hmapping *)malloc(sizeof *m);
    m->fd = fd, m->size = size, m->writable = (protect & 0x0C) != 0;   /* PAGE_READWRITE | PAGE_WRITECOPY */
    uint32_t h = hle_handle_alloc(HLE_H_MAPPING, m);
    if (!h) { mapping_closer(m); RET(0, 6); }
    hle_set_last_error(0);
    RET(h, 6);
}
#define MAX_VIEWS 64
static struct { uint32_t addr, len; } g_views[MAX_VIEWS];
static void k_MapViewOfFile(void) {                      /* (hMap, access, offHigh, offLow, bytes) */
    hmapping *m = (hmapping *)hle_handle_obj(A32(0), HLE_H_MAPPING);
    uint64_t off = (uint64_t)A32(2) << 32 | A32(3);
    if (!m || off >= m->size) { hle_set_last_error(6); RET(0, 5); }
    uint64_t len = A32(4) ? A32(4) : m->size - off;
    int copy = A32(1) == 1;                                /* FILE_MAP_COPY */
    int prot = PROT_READ | (m->writable || copy ? PROT_WRITE : 0);
    /* the view lives in guest memory: reserve it there, then put the file over
     * it (a pagefile mapping is the reservation's own zeroed pages) */
    uint32_t va = hle_vm_reserve(0, (uint32_t)len);
    if (!va) { hle_set_last_error(8); RET(0, 5); }       /* ERROR_NOT_ENOUGH_MEMORY */
#if defined(__EMSCRIPTEN__) || defined(_WIN32)
    /* no mmap of a file at an address: the view is a copy (writes to it do
     * not reach the file) */
    (void)prot;
#ifdef _WIN32                    /* mingw has no pread */
#define pread(fd, p, n, at) (lseek((fd), (at), SEEK_SET) < 0 ? -1 : read((fd), (p), (unsigned)(n)))
#endif
    for (size_t done = 0; m->fd >= 0 && done < len;) {
        ssize_t r = pread(m->fd, (uint8_t *)hle_ptr(va) + done, len - done, (off_t)(off + done));
        if (r <= 0) break;
        done += (size_t)r;
    }
#else
    if (m->fd >= 0 && mmap(hle_ptr(va), len, prot, MAP_FIXED | (copy ? MAP_PRIVATE : MAP_SHARED), m->fd, (off_t)off) == MAP_FAILED) {
        hle_vm_release(va, (uint32_t)len); hle_set_last_error(8); RET(0, 5);
    }
#endif
    for (int i = 0; i < MAX_VIEWS; i++) if (!g_views[i].addr) { g_views[i].addr = va, g_views[i].len = (uint32_t)len; break; }
    RET(va, 5);
}
static void k_UnmapViewOfFile(void) {
    for (int i = 0; i < MAX_VIEWS; i++)
        if (g_views[i].addr && g_views[i].addr == A32(0)) {
            hle_vm_release(g_views[i].addr, g_views[i].len);
            g_views[i].addr = 0;
            RET(1, 1);
        }
    RET(0, 1);
}

/* ---- the process: one CPU of it, and no others to list ---- */
static void k_GetProcessAffinityMask(void) {             /* (hProcess, &process, &system) */
    if (A32(1)) MEM32(A32(1)) = 1;
    if (A32(2)) MEM32(A32(2)) = 1;
    RET(1, 3);
}
static void k_SetProcessAffinityMask(void) { RET(1, 2); }
static void k_CreateToolhelp32Snapshot(void) { hle_set_last_error(5); RET(INVALID_HANDLE, 2); }   /* ERROR_ACCESS_DENIED */
static void k_Process32First(void) { hle_set_last_error(18); RET(0, 2); }                     /* ERROR_NO_MORE_FILES */
static void k_OpenProcess(void) { hle_set_last_error(5); RET(0, 3); }

const win32hle_shim win32hle_kernel32_ext[] = {
    { "GetProcessAffinityMask", k_GetProcessAffinityMask }, { "SetProcessAffinityMask", k_SetProcessAffinityMask },
    { "CreateToolhelp32Snapshot", k_CreateToolhelp32Snapshot }, { "Process32First", k_Process32First },
    { "Process32Next", k_Process32First }, { "OpenProcess", k_OpenProcess },
    { "CreateFileMappingA", k_CreateFileMappingA }, { "MapViewOfFile", k_MapViewOfFile },
    { "UnmapViewOfFile", k_UnmapViewOfFile },
    { "GetFullPathNameA", k_GetFullPathNameA },
    { "OpenFile", k_OpenFile }, { "_hread", k__lread }, { "_hwrite", k__lwrite },
    { "_lopen", k__lopen }, { "_lcreat", k__lcreat }, { "_lread", k__lread },
    { "_lwrite", k__lwrite }, { "_lclose", k__lclose }, { "_llseek", k__llseek },
    { "CreateFileA",                k_CreateFileA },
    { "ReadFile",                   k_ReadFile },
    { "WriteFile",                  k_WriteFile },
    { "SetFilePointer",             k_SetFilePointer },
    { "SetEndOfFile",               k_SetEndOfFile },
    { "FlushFileBuffers",           k_FlushFileBuffers },
    { "GetFileSize",                k_GetFileSize },
    { "GetFileType",                k_GetFileType },
    { "CloseHandle",                k_CloseHandle },
    { "GetFileTime",                k_GetFileTime },
    { "SetFileTime",                k_SetFileTime },
    { "GetFileInformationByHandle", k_GetFileInformationByHandle },
    { "GetFileAttributesA",         k_GetFileAttributesA },
    { "SetFileAttributesA",         k_SetFileAttributesA },
    { "CreateDirectoryA",           k_CreateDirectoryA },
    { "RemoveDirectoryA",           k_RemoveDirectoryA },
    { "DeleteFileA",                k_DeleteFileA },
    { "MoveFileA",                  k_MoveFileA },
    { "CopyFileA",                  k_CopyFileA },
    { "FindFirstFileA",             k_FindFirstFileA },
    { "FindNextFileA",              k_FindNextFileA },
    { "FindClose",                  k_FindClose },
    { "GetDiskFreeSpaceA",          k_GetDiskFreeSpaceA },
    { "GetDiskFreeSpaceExA",        k_GetDiskFreeSpaceExA },
    { "GetVolumeInformationA",      k_GetVolumeInformationA },
    { "GetDriveTypeA",              k_GetDriveTypeA },
    { "GetSystemTime",              k_GetSystemTime },
    { "GetLocalTime",               k_GetLocalTime },
    { "GetSystemTimeAsFileTime",    k_GetSystemTimeAsFileTime },
    { "FileTimeToSystemTime",       k_FileTimeToSystemTime },
    { "SystemTimeToFileTime",       k_SystemTimeToFileTime },
    { "FileTimeToLocalFileTime",    k_FileTimeToLocalFileTime },
    { "LocalFileTimeToFileTime",    k_LocalFileTimeToFileTime },
    { "CompareFileTime",            k_CompareFileTime },
    { "DosDateTimeToFileTime",      k_DosDateTimeToFileTime },
    { "FileTimeToDosDateTime",      k_FileTimeToDosDateTime },
    { "GetTimeZoneInformation",     k_GetTimeZoneInformation },
    { "GetPrivateProfileStringA",   k_GetPrivateProfileStringA },
    { "GetPrivateProfileIntA",      k_GetPrivateProfileIntA },
    { "WritePrivateProfileStringA", k_WritePrivateProfileStringA },
    { 0, 0 }
};
