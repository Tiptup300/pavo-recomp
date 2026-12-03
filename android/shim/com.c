/* COM: the apartment calls. Nothing to set up; CoCreateInstance comes with the first
 * class the slice asks for. */
#include "shim.h"

uint32_t shim_CoInitializeEx(uint32_t reserved, uint32_t model) { return 0; }
void shim_CoUninitialize(void) {}
