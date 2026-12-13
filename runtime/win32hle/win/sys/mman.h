/* win/sys/mman.h - mmap on VirtualAlloc, for win32hle on Windows: enough for
 * guest_mem.c (reserve the guest's 4 GB, commit and decommit within it). A
 * file is never mapped: MapViewOfFile copies it in (kernel32_ext.c). */
#pragma once
#include <stddef.h>
#include <sys/types.h>
#define PROT_NONE  0
#define PROT_READ  1
#define PROT_WRITE 2
#define PROT_EXEC  4
#define MAP_SHARED    0x01
#define MAP_PRIVATE   0x02
#define MAP_FIXED     0x10
#define MAP_ANONYMOUS 0x20
#define MAP_NORESERVE 0x4000
#define MAP_FAILED ((void *)-1)
#define MADV_DONTNEED 4
void *mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off);
int munmap(void *addr, size_t len);
int mprotect(void *addr, size_t len, int prot);
int madvise(void *addr, size_t len, int advice);
int getpagesize(void);
