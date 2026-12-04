/* The user's locale: English (United States), 0x409, until the shell sets another. */
#include "shim.h"

static uint32_t user_lcid = 0x409;

uint32_t shim_GetUserDefaultLCID(void) { return __atomic_load_n(&user_lcid, __ATOMIC_RELAXED); }

uint32_t shim_SetUserDefaultLCID(uint32_t lcid) {
    __atomic_store_n(&user_lcid, lcid, __ATOMIC_RELAXED);
    return 1;
}
