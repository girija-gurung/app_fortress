#ifndef APP_FORTRESS_PROXY_DETECTION_H
#define APP_FORTRESS_PROXY_DETECTION_H

#include "common.h"

/**
 * Check if a proxy is configured
 *
 * Checks system proxy settings
 *
 * @return DETECTION_TRUE if proxy detected, DETECTION_FALSE otherwise
 */
int detect_proxy(void);

#endif // APP_FORTRESS_PROXY_DETECTION_H
