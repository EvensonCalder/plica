#include <stdint.h>

#if defined(_WIN32)
#include <windows.h>
int plica_fs_available_bytes_w(const uint16_t* path_utf16, uint64_t* out_bytes) {
    ULARGE_INTEGER avail;
    if (!GetDiskFreeSpaceExW((LPCWSTR)path_utf16, &avail, NULL, NULL)) {
        return 0;
    }
    *out_bytes = (uint64_t)avail.QuadPart;
    return 1;
}
#else
#include <sys/statvfs.h>
int plica_fs_available_bytes(const char* path, uint64_t* out_bytes) {
    struct statvfs st;
    if (statvfs(path, &st) != 0) {
        return 0;
    }
    uint64_t frsize = (st.f_frsize > 0) ? (uint64_t)st.f_frsize : (uint64_t)st.f_bsize;
    *out_bytes = (uint64_t)st.f_bavail * frsize;
    return 1;
}
#endif
