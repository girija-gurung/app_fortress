# App Fortress ProGuard Rules

# Keep plugin class
-keep class com.app.fortress.AppFortressPlugin { *; }

# Keep native methods
-keepclasseswithmembernames class * {
    native <methods>;
}

# Play Integrity API
-keep class com.google.android.play.core.integrity.** { *; }

# Remove logging in release
-assumenosideeffects class android.util.Log {
    public static boolean isLoggable(java.lang.String, int);
    public static int v(...);
    public static int d(...);
    public static int i(...);
    public static int w(...);
    public static int e(...);
}

# Obfuscation settings
-repackageclasses 'a'
-allowaccessmodification
-useuniqueclassmembernames
