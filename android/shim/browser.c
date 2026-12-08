/* Web links in the phone's browser (QUEUE.md 1026).
 *
 * The firmware's browser is a program of its own, ZIE.exe, not in the build. gemstone
 * starts it through the application manager: ZAM0: request 0 (FUN_0007018c: the command
 * line +12, its length +16, flags +20, 0x600 for the browser; the HRESULT back at +4), for
 * which zam_serv closes the shell and starts the program (FUN_41893edc), so a start that
 * failed ended the run. gemstone starts it three ways: "ZIE.exe" (the Internet item, gone
 * since 1022: FUN_000606b4), "ZIE.exe URL" (About's privacy statement, string 0x25e, after
 * a dialog's yes: FUN_0005caf8) and "ZIE.exe -zmi ID" (a web pin on quickplay, FUN_0005e374,
 * which only the browser makes).
 *
 * Here the request is answered at once and the shell stays: a URL, or nothing for the
 * browser itself, goes to the host app as a line in $ZOPEN, which it opens with Android's
 * "Open with" (MainActivity.kt); a pin is left (there are none). */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include "shim.h"

#define ZAM_START 0u

/* 1 if buf is a ZAM0: request to start ZIE.exe, answered (hr 0 at +4). */
int z_browser_request(uint32_t buf, uint32_t n) {
    if (!buf || n < 0x18 || ((uint16_t *)Z_MEM(buf))[0] != ZAM_START || !U32(buf)[3])
        return 0;
    const uint16_t *w = W16(U32(buf)[3]);
    char line[600];
    size_t k = 0;
    for (; w[k] && k < sizeof line - 1; k++)
        line[k] = w[k] < 0x80 ? (char)w[k] : '?';
    line[k] = 0;
    if (strncasecmp(line, "ZIE.exe", 7) || (line[7] && line[7] != ' '))
        return 0;
    const char *arg = line + 7;
    while (*arg == ' ')
        arg++;
    U32(buf)[1] = 0;
    if (!strncmp(arg, "-zmi", 4)) {
        fprintf(stderr, "zrt: browser: a web pin (%s), left\n", arg);
        return 1;
    }
    const char *f = getenv("ZOPEN");
    int fd = f ? open(f, O_WRONLY | O_CREAT | O_TRUNC, 0600) : -1;
    if (fd < 0 || write(fd, arg, strlen(arg)) < 0 || write(fd, "\n", 1) < 0)
        fprintf(stderr, "zrt: browser: \"%s\" not passed on (no ZOPEN)\n", arg);
    else
        fprintf(stderr, "zrt: browser: \"%s\" to the phone's browser\n", *arg ? arg : "(the browser)");
    if (fd >= 0)
        close(fd);
    return 1;
}
