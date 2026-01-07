#ifndef APP_FORTRESS_EMULATOR_DETECTION_H
#define APP_FORTRESS_EMULATOR_DETECTION_H

#include "common.h"

/**
 * Check if the device is an emulator
 *
 * Uses multiple detection methods:
 * - File system checks (QEMU, Goldfish, VirtualBox files)
 * - CPU architecture analysis
 * - System property checks
 *
 * @return DETECTION_TRUE if emulator detected, DETECTION_FALSE otherwise
 */
int detect_emulator(void);

#endif // APP_FORTRESS_EMULATOR_DETECTION_H
