/* The first setup a PC sync did on the Zune, done at boot instead (there's no PC here).
 *
 * The shell keeps config value 0x17 in zconfig_serv (no default in its table at 0x418f9128,
 * so it lives only in zconfig.dat): "missing or nonzero" means the device was never synced,
 * and gemstone's FUN_0001c7d8 (zam_serv and zhud_serv read it too) then turns settings and
 * other menu items into the alert "To continue, sync with the Zune software on your PC."
 * (FUN_000609ec). On the device the value is cleared after a sync partnership: gemstone's
 * FUN_000869bc asks ZNE: for request 12 and calls FUN_0001c438(0). Here it's cleared before
 * the shell starts, with the same request gemstone sends (FUN_0007045c): ZCO0: ioctl 0x202,
 * request 2, the value's id at +12, a pointer to it at +16 and its size at +20. */
#include <stdio.h>
#include <string.h>
#include "shim.h"

#define IOCTL_ZCO 0x202u
#define ZCO_SET 2u
#define SYNCED_ONCE 0x17u     /* 0 once the device has been set up */

/* In services.exe, after the services start. */
void z_first_setup(void) {
    static const uint16_t dev[] = {'Z', 'C', 'O', '0', ':', 0};
    uint32_t zco = z_open_device(dev, 0, 0);
    uint32_t req = z_alloc(28);
    if (!zco || zco == INVALID_HANDLE_VALUE || !req) {
        fprintf(stderr, "zrt: setup: no ZCO0: (0x%x)\n", zco);
        return;
    }
    uint32_t *p = U32(req);
    memset(p, 0, 28);
    p[0] = ZCO_SET;
    p[3] = SYNCED_ONCE;
    p[4] = req + 24;      /* the value, 0, after the request */
    p[5] = 4;
    uint32_t ok = shim_DeviceIoControl(zco, IOCTL_ZCO, req, 24, 0, 0, 0, 0);
    fprintf(stderr, "zrt: setup: config 0x%x = 0 (as after a first sync): %s, hr 0x%08x\n", SYNCED_ONCE,
            ok ? "ok" : "failed", p[1]);
}
