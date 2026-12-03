/* Modules and processes: module handles are image addresses (as on WinCE), a module's
 * file is \Windows\<name>, and TerminateProcess on the current process ends the run. */
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <strings.h>
#include <unistd.h>
#include "shim.h"

static const struct z_mod *exe(void) {
    for (const struct z_mod *const *m = z_mods; *m; m++)
        if (!(*m)->dll)
            return *m;
    return 0;
}

uint32_t shim_GetModuleFileNameW(uint32_t module, uint32_t buf, uint32_t n) {
    const struct z_mod *m = module ? z_module(module) : exe();
    char path[96];
    if (!m || (module && m->lo != module)) {
        z_set_error(ERROR_MOD_NOT_FOUND);
        return 0;
    }
    uint32_t len = (uint32_t)snprintf(path, sizeof path, "\\Windows\\%s", m->name), i;
    if (!n) {
        z_set_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    for (i = 0; i < len && i < n - 1; i++)
        W16(buf)[i] = (uint8_t)path[i];
    W16(buf)[i] = 0;
    if (i < len) {
        z_set_error(ERROR_INSUFFICIENT_BUFFER);
        return n;
    }
    return len;
}

/* A name matches a module with or without its folder and, for a DLL, its extension. */
uint32_t shim_GetModuleHandleW(uint32_t name) {
    if (!name)
        return exe() ? exe()->lo : 0;
    const uint16_t *s = W16(name), *base = s;
    for (const uint16_t *p = s; *p; p++)
        if (*p == '\\' || *p == '/')
            base = p + 1;
    for (const struct z_mod *const *m = z_mods; *m; m++) {
        const char *t = (*m)->name;
        uint32_t i = 0;
        while (base[i] && t[i] && base[i] < 0x80 && tolower(base[i]) == tolower((uint8_t)t[i]))
            i++;
        if (!base[i] && (!t[i] || ((*m)->dll && !strcasecmp(t + i, ".dll"))))
            return (*m)->lo;
    }
    z_set_error(ERROR_MOD_NOT_FOUND);
    return 0;
}

uint32_t shim_DisableThreadLibraryCalls(uint32_t module) { return 1; }

uint32_t shim_TerminateProcess(uint32_t process, uint32_t code) {
    if (process != CURRENT_PROCESS && process != z_process_id())
        z_stop("TerminateProcess(0x%x, %u): another process", process, code);
    fprintf(stderr, "zrt: TerminateProcess(current, %u): the run ends\n", code);
    fflush(NULL);
    _exit((int)code);
}
