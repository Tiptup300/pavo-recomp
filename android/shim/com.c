/* COM: the apartment calls. Nothing to set up; CoCreateInstance comes with the first
 * class the slice asks for. */
#include <string.h>
#include "shim.h"

uint32_t shim_CoInitializeEx(uint32_t reserved, uint32_t model) { return 0; }
void shim_CoUninitialize(void) {}

/* BSTRs: the length in bytes in the word before the string, then the string and a zero
 * unit. zmedia_serv copies a text out of one (FUN_41a39b10; its default is SysAllocString(L""));
 * the stub's null faulted the media service when an audiobook was played. */
uint32_t shim_SysAllocString(uint32_t s) {
    if (!s)
        return 0;
    uint32_t n = 2 * z_wlen(s), p = z_alloc(4 + n + 2);
    if (!p)
        return 0;
    *U32(p) = n;
    memcpy(Z_MEM(p + 4), Z_MEM(s), n + 2);
    return p + 4;
}

void shim_SysFreeString(uint32_t b) {
    if (b)
        z_free(b - 4);
}
