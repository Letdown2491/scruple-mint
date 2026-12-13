# Keep JNA and UniFFI generated bindings intact under R8/ProGuard shrinking.
-keep class com.sun.jna.** { *; }
-keep class * implements com.sun.jna.** { *; }
-keep class money.scruple.ecash.ffi.** { *; }
-dontwarn java.awt.**
