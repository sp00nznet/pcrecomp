/* win/sys/statvfs.h - GetDiskFreeSpace for kernel32_ext.c's GetDiskFreeSpace(Ex). */
#pragma once
struct statvfs { unsigned long f_bsize, f_frsize; unsigned long long f_blocks, f_bfree, f_bavail; };
int statvfs(const char *path, struct statvfs *out);
