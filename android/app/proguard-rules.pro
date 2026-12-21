# Phase 1 minimal ProGuard rules placeholder
-keepattributes *Annotation*, Signature, InnerClasses, EnclosingMethod
-keep class io.github.wonceylan.wishghost.config.PairingConfig { *; }
-keep class io.github.wonceylan.wishghost.audit.AuditEntry { *; }
-keep class io.github.wonceylan.wishghost.service.UiNodeSnapshot { *; }
-keep class io.github.wonceylan.wishghost.shizuku.** { *; }
-keep class io.github.wonceylan.wishghost.dhizuku.** { *; }
