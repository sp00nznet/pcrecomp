/* win/dlfcn.h - LoadLibrary, for d3d_vulkan.c's Vulkan loader. */
#pragma once
#define RTLD_NOW   2
#define RTLD_LOCAL 0
void *dlopen(const char *name, int flags);
void *dlsym(void *lib, const char *name);
int dlclose(void *lib);
