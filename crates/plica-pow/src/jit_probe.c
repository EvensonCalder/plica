/* Probe whether the current OS/sandbox allows RW->RX->RW page transitions for HashWX JIT.
 * Kept separate from vendored upstream tevador/hashwx so vendor/hashwx remains bit-for-bit upstream. */
#if !defined(_WIN32) && !defined(__CYGWIN__) && !defined(__wasm__)
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#ifndef _BSD_SOURCE
#define _BSD_SOURCE
#endif
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#endif
#include <stddef.h>

#if defined(__wasm__)
int plica_hashwx_jit_probe(void) {
    return 0;
}
#elif defined(_WIN32) || defined(__CYGWIN__)
#include <windows.h>
int plica_hashwx_jit_probe(void) {
    void* mem = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem) {
        return 0;
    }
    DWORD oldp = 0;
    int ok = VirtualProtect(mem, 4096, PAGE_EXECUTE_READ, &oldp) != 0
        && VirtualProtect(mem, 4096, PAGE_READWRITE, &oldp) != 0;
    VirtualFree(mem, 0, MEM_RELEASE);
    return ok ? 1 : 0;
}
#else
#include <sys/mman.h>
#include <unistd.h>
#ifndef MAP_ANONYMOUS
#define MAP_ANONYMOUS MAP_ANON
#endif
int plica_hashwx_jit_probe(void) {
    long ps = sysconf(_SC_PAGESIZE);
    size_t sz = (ps > 0) ? (size_t)ps : 4096;
    void* mem = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    if (mem == MAP_FAILED) {
        return 0;
    }
    int ok = (mprotect(mem, sz, PROT_READ | PROT_EXEC) == 0)
        && (mprotect(mem, sz, PROT_READ | PROT_WRITE) == 0);
    munmap(mem, sz);
    return ok ? 1 : 0;
}
#endif
