/* The power manager: the device is always on, on AC power with a full battery (the
 * phone's own battery state can come in later). Notifications and requirements are
 * handles that never fire. */
#include <string.h>
#include "shim.h"

/* An API set (0x51 is the media service's wait) is always ready: WAIT_OBJECT_0. */
uint32_t shim_WaitForAPIReady(uint32_t slot, uint32_t ms) { return 0; }

uint32_t shim_RequestPowerNotifications(uint32_t queue, uint32_t flags) {
    if (!queue) {
        z_set_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    return z_handle(K_NOTIFY, 0, 0);
}

uint32_t shim_StopPowerNotifications(uint32_t h) { return shim_CloseHandle(h); }

uint32_t shim_SetPowerRequirement(uint32_t device, uint32_t state, uint32_t flags, uint32_t system,
                                  uint32_t system_flags) {
    return z_handle(K_NOTIFY, 0, 0);
}

uint32_t shim_ReleasePowerRequirement(uint32_t h) {
    return shim_CloseHandle(h) ? ERROR_SUCCESS : ERROR_INVALID_HANDLE;
}

/* Every device in D0 (full on). */
uint32_t shim_GetDevicePower(uint32_t device, uint32_t flags, uint32_t state) {
    if (state)
        U32(state)[0] = 0;
    return ERROR_SUCCESS;
}

/* SYSTEM_POWER_STATUS_EX2: {u8 ACLineStatus, BatteryFlag, BatteryLifePercent, Reserved1;
 * BatteryLifeTime, BatteryFullLifeTime; u8 Reserved2, BackupBatteryFlag,
 * BackupBatteryLifePercent, Reserved3; BackupBatteryLifeTime, BackupBatteryFullLifeTime,
 * BatteryVoltage (mV), BatteryCurrent, BatteryAverageCurrent, BatteryAverageInterval,
 * BatterymAHourConsumed, BatteryTemperature (0.1 C), BackupBatteryVoltage; u8
 * BatteryChemistry}; returns the bytes written. */
uint32_t shim_GetSystemPowerStatusEx2(uint32_t status, uint32_t len, uint32_t update) {
    uint8_t s[60] = {0};
    uint32_t w[13] = {0xffffffffu, 0xffffffffu, 0, 0xffffffffu, 0xffffffffu, 4100, 0, 0, 0, 0, 250, 0, 0};
    s[0] = 1;                                /* AC_LINE_ONLINE */
    s[1] = 1;                                /* BATTERY_FLAG_HIGH */
    s[2] = 100;
    memcpy(s + 4, w, 8);                     /* life times: unknown */
    s[12] = 0;
    s[13] = 8;                               /* BATTERY_FLAG_NO_BATTERY (backup) */
    s[14] = 0xff;
    memcpy(s + 16, w + 3, 8);
    memcpy(s + 24, w + 5, 28);               /* voltage ... backup voltage */
    s[52] = 4;                               /* BATTERY_CHEMISTRY_LION */
    if (!status || !len)
        return 0;
    uint32_t n = len < 53 ? len : 53;
    memcpy(Z_MEM(status), s, n);
    return n;
}
