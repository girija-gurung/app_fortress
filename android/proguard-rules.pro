# ==============================================================================
# PRODUCTION PROGUARD RULES - APP SECURITY MODULE
# ==============================================================================
# Add these rules to your android/app/proguard-rules.pro

# ==============================================================================
# BASIC OBFUSCATION SETTINGS
# ==============================================================================

# Optimize and obfuscate
-optimizationpasses 5
-dontusemixedcaseclassnames
-dontskipnonpubliclibraryclasses
-dontpreverify
-verbose

# Optimization settings
-optimizations !code/simplification/arithmetic,!code/simplification/cast,!field/*,!class/merging/*

# ==============================================================================
# KEEP RULES FOR FLUTTER
# ==============================================================================

-keep class io.flutter.** { *; }
-keep class io.flutter.plugins.** { *; }
-keep class io.flutter.embedding.** { *; }

# Keep Flutter plugin registrants
-keep class io.flutter.plugins.GeneratedPluginRegistrant { *; }

# ==============================================================================
# SECURITY MODULE SPECIFIC RULES
# ==============================================================================

# Keep the integrity plugin class names but obfuscate internals
-keep class com.app.security.IntegrityPlugin { 
    public <methods>; 
}

# Keep Play Integrity API classes
-keep class com.google.android.play.core.integrity.** { *; }
-keep class com.google.android.gms.** { *; }

# ==============================================================================
# ANTI-REVERSE ENGINEERING
# ==============================================================================

# Remove logging in release builds
-assumenosideeffects class android.util.Log {
    public static boolean isLoggable(java.lang.String, int);
    public static int v(...);
    public static int d(...);
    public static int i(...);
    public static int w(...);
    public static int e(...);
    public static int wtf(...);
}

# Remove System.out and System.err
-assumenosideeffects class java.io.PrintStream {
    public void println(...);
    public void print(...);
}

# Strip debug information
-renamesourcefileattribute SourceFile
-keepattributes SourceFile,LineNumberTable

# Obfuscate string constants (helps prevent static analysis)
-adaptclassstrings
-adaptresourcefilenames
-adaptresourcefilecontents

# ==============================================================================
# ENCRYPTION KEEP RULES
# ==============================================================================

# Keep encryption-related classes if using Java crypto
-keep class javax.crypto.** { *; }
-keep class javax.crypto.spec.** { *; }
-keep class java.security.** { *; }

# ==============================================================================
# NATIVE LIBRARY PROTECTION
# ==============================================================================

# Keep native method names
-keepclasseswithmembernames class * {
    native <methods>;
}

# ==============================================================================
# SERIALIZATION KEEP RULES
# ==============================================================================

# Keep Parcelable implementations
-keepclassmembers class * implements android.os.Parcelable {
    public static final android.os.Parcelable$Creator CREATOR;
}

# Keep Serializable classes
-keepclassmembers class * implements java.io.Serializable {
    static final long serialVersionUID;
    private static final java.io.ObjectStreamField[] serialPersistentFields;
    private void writeObject(java.io.ObjectOutputStream);
    private void readObject(java.io.ObjectInputStream);
    java.lang.Object writeReplace();
    java.lang.Object readResolve();
}

# ==============================================================================
# ENUM PROTECTION
# ==============================================================================

-keepclassmembers enum * {
    public static **[] values();
    public static ** valueOf(java.lang.String);
}

# ==============================================================================
# ANNOTATION KEEP RULES
# ==============================================================================

-keepattributes *Annotation*
-keepattributes Signature
-keepattributes Exceptions
-keepattributes InnerClasses
-keepattributes EnclosingMethod

# ==============================================================================
# REFLECTION PROTECTION
# ==============================================================================

# If you use reflection, keep those classes
# -keep class com.yourpackage.** { *; }

# ==============================================================================
# ADDITIONAL HARDENING
# ==============================================================================

# Repackage classes into a single package (harder to navigate)
-repackageclasses 'a'
-allowaccessmodification

# Use unique member names across classes
-useuniqueclassmembernames

# Flatten package hierarchy
-flattenpackagehierarchy 'a'

# ==============================================================================
# REMOVE UNUSED CODE
# ==============================================================================

# Remove unused code paths
-dontwarn **
-ignorewarnings

# ==============================================================================
# HTTP CLIENT RULES
# ==============================================================================

# OkHttp (if used)
-dontwarn okhttp3.**
-dontwarn okio.**
-dontwarn javax.annotation.**
-keepnames class okhttp3.internal.publicsuffix.PublicSuffixDatabase

# Retrofit (if used)
-dontwarn retrofit2.**
-keep class retrofit2.** { *; }
-keepattributes Signature
-keepattributes Exceptions

# ==============================================================================
# JSON SERIALIZATION
# ==============================================================================

# Gson (if used)
-keep class com.google.gson.** { *; }
-keepattributes Signature
-keepattributes *Annotation*

# ==============================================================================
# END OF PROGUARD RULES
# ==============================================================================
