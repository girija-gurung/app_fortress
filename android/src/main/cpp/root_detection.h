#ifndef APP_FORTRESS_ROOT_DETECTION_H
#define APP_FORTRESS_ROOT_DETECTION_H

#include "common.h"

/**
 * Check if the device is rooted
 *
 * Uses multiple detection methods:
 * - SU binary checks
 * - Root management app checks
 * - System partition write access
 * - Dangerous properties
 *
 * @return DETECTION_TRUE if root detected, DETECTION_FALSE otherwise
 */
int detect_root(void);

#endif // APP_FORTRESS_ROOT_DETECTION_H
