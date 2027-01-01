import '../app_fortress_platform_interface.dart';

/// Combines the app-wide switch with the mounted `ScreenProtectionScope`s, so
/// that turning one off doesn't expose a page that another still protects.
abstract class ScreenProtection {
  static bool _appWide = false;
  static int _scopes = 0;

  static Future<bool> enableAppWide() {
    _appWide = true;
    return _platform.enableScreenProtection();
  }

  static Future<bool> disableAppWide() {
    _appWide = false;
    return _disableIfUnused();
  }

  static Future<bool> addScope() {
    _scopes++;
    return _platform.enableScreenProtection();
  }

  static Future<bool> removeScope({required bool keepProtection}) {
    _scopes--;
    if (keepProtection) _appWide = true;
    return _disableIfUnused();
  }

  static Future<bool> _disableIfUnused() async {
    if (_appWide || _scopes > 0) return false;
    return _platform.disableScreenProtection();
  }

  static AppFortressPlatform get _platform => AppFortressPlatform.instance;
}
