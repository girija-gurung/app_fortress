#ifndef APP_FORTRESS_VPN_DETECTION_H
#define APP_FORTRESS_VPN_DETECTION_H

#include "common.h"

/**
 * Check if a VPN is active
 *
 * Checks network interfaces for VPN indicators
 *
 * @return DETECTION_TRUE if VPN detected, DETECTION_FALSE otherwise
 */
int detect_vpn(void);

#endif // APP_FORTRESS_VPN_DETECTION_H
