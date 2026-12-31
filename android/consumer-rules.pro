# Consumer ProGuard/R8 rules, applied to the app that uses app_fortress.
#
# Keep the plugin class and its JNI methods: the native library (libapp_fortress_native.so)
# looks them up by name, so R8 must not rename or remove them in the host app's release build.
# Only rules about this plugin belong here: they apply to the whole host app.
-keep class com.app.fortress.AppFortressPlugin { *; }
-keepclasseswithmembernames class com.app.fortress.** {
    native <methods>;
}
