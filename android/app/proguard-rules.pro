# ==============================================================================
# WishGhost (io.github.wonceylan.wishghost) Release R8 / ProGuard Rules
# NOTE: Release builds MUST archive mapping.txt alongside the signed APK for
#       crash stack-trace deobfuscation (app/build/outputs/mapping/release/mapping.txt).
# ==============================================================================

# 1. Core JVM / Kotlin / Stack-trace Attributes
-keepattributes *Annotation*, Signature, InnerClasses, EnclosingMethod, Exceptions, RuntimeVisibleAnnotations, RuntimeVisibleParameterAnnotations, SourceFile, LineNumberTable

# 2. kotlinx.serialization — All @Serializable models (top-level, nested, private)
# Preserves model class names, properties, Companion.serializer(), and generated $$serializer.
-keep,includedescriptorclasses @kotlinx.serialization.Serializable class io.github.wonceylan.wishghost.** { *; }
-keep,includedescriptorclasses class io.github.wonceylan.wishghost.**$$serializer { *; }
-keepclassmembers class io.github.wonceylan.wishghost.** {
    *** Companion;
}
-keepclasseswithmembers class io.github.wonceylan.wishghost.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keepclassmembers enum io.github.wonceylan.wishghost.** {
    public static **[] values();
    public static ** valueOf(java.lang.String);
}

# 3. Shizuku & Dhizuku UserService + AIDL IPC Contracts
# UserServices are instantiated reflectively across process boundaries by Shizuku / Dhizuku servers.
-keep class io.github.wonceylan.wishghost.shizuku.MuseShizukuUserService { *; }
-keep class io.github.wonceylan.wishghost.shizuku.IMuseShizukuService { *; }
-keep class io.github.wonceylan.wishghost.shizuku.IMuseShizukuService$* { *; }

-keep class io.github.wonceylan.wishghost.dhizuku.MuseDhizukuUserService { *; }
-keep class io.github.wonceylan.wishghost.dhizuku.IMuseDhizukuService { *; }
-keep class io.github.wonceylan.wishghost.dhizuku.IMuseDhizukuService$* { *; }

# Keep all app-owned AIDL IInterface implementations and Shizuku/Dhizuku Binder bridges
-keep class io.github.wonceylan.wishghost.** implements android.os.IInterface { *; }
-keep class rikka.shizuku.** { *; }
-keep class moe.shizuku.** { *; }
-keep class com.rosan.dhizuku.** { *; }

# 4. Standalone app_process Entrypoint (uid/gid=2000 shell downgrade helper)
# Invoked externally via `/system/bin/app_process /system/bin io.github.wonceylan.wishghost.shizuku.ShellDisplayHelperMain`
-keep class io.github.wonceylan.wishghost.shizuku.ShellDisplayHelperMain {
    public static void main(java.lang.String[]);
    *;
}

# 5. HiddenApiBypass & ART Reflection Points
# HiddenApiBypass relies on exact ART stub class/field layouts in org.lsposed.hiddenapibypass.Helper$*
# accessed via sun.misc.Unsafe; never shrink, obfuscate, or reorder its members.
-keep class org.lsposed.hiddenapibypass.** { *; }
-dontwarn sun.misc.Unsafe
-dontwarn dalvik.system.VMRuntime

# 6. Third-Party Libraries (Consumer Rules Audited in R8 configuration.txt)
# - ML Kit Chinese Text Recognition (com.google.mlkit:text-recognition-chinese):
#   Ships AAR consumer proguard rules covering JNI native bridges, Dynamite/vision-common,
#   and ChineseTextRecognizerOptions; no extra wildcards needed.
# - ZXing Core (com.google.zxing:core):
#   Pure Java QR encode/decode library without reflection or JNI; safe under R8 shrinking.
# - OkHttp 4.12 (com.squareup.okhttp3:okhttp + okio):
#   Ships consumer proguard rules in META-INF/proguard/okhttp3.pro & okio.pro
#   (optional Conscrypt/BouncyCastle/OpenJSSE platform classes).
-dontwarn org.bouncycastle.**
-dontwarn org.conscrypt.**
-dontwarn org.openjsse.**

