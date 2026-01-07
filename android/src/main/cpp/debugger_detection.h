#ifndef APP_FORTRESS_DEBUGGER_DETECTION_H
#define APP_FORTRESS_DEBUGGER_DETECTION_H

#include "common.h"

/**
 * Check if a debugger is attached
 * Checks specifically for active debuggers (TracerPid)
 */
int detect_active_debugger(void);

/**
 * Checks specifically for hooking frameworks (Frida, Xposed)
 */
int detect_hooking_framework(void);

#endif // APP_FORTRESS_DEBUGGER_DETECTION_H
