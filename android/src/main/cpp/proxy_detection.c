/**
 * Proxy Detection Module
 *
 * Detects if a proxy is configured using system properties.
 * Native checks are harder to hook than Java calls.
 */

#include "proxy_detection.h"
#include <stdio.h>
#include <string.h>

/**
 * Check system properties for proxy configuration
 * Uses getprop command which is harder to intercept than System.getProperty()
 */
static int check_system_proxy_properties(void) {
  const char *proxy_props[] = {"net.gprs.http-proxy",
                               "net.proxy.host",
                               "net.proxy.port",
                               "wifi.http_proxy.host",
                               "http.proxyHost",
                               "http.proxyPort",
                               NULL};

  for (int i = 0; proxy_props[i] != NULL; i++) {
    char command[128];
    snprintf(command, sizeof(command), "getprop %s", proxy_props[i]);

    FILE *f = popen(command, "r");
    if (f != NULL) {
      char value[128];
      if (fgets(value, sizeof(value), f) != NULL) {
        // Trim newline
        value[strcspn(value, "\n")] = 0;

        if (strlen(value) > 0 && strcmp(value, "0") != 0 &&
            strcmp(value, ":0") != 0) {
          LOGI("Proxy property detected: %s = %s", proxy_props[i], value);
          pclose(f);
          return DETECTION_TRUE;
        }
      }
      pclose(f);
    }
  }

  return DETECTION_FALSE;
}

/**
 * Main proxy detection function
 */
int detect_proxy(void) {
  if (check_system_proxy_properties())
    return DETECTION_TRUE;

  return DETECTION_FALSE;
}
