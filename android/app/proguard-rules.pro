# S3nomi Android R8 / ProGuard rules
-keep class com.s3nomi.app.** { *; }
-keep class io.flutter.** { *; }
-keep class com.flutter_rust_bridge.** { *; }
-dontwarn java.lang.invoke.StringConcatFactory

# Flutter embedding references optional Play Core split-install classes for deferred components;
# S3nomi ships self-contained APKs with zero Play dynamic feature modules.
-dontwarn com.google.android.play.core.splitcompat.SplitCompatApplication
-dontwarn com.google.android.play.core.splitinstall.**
-dontwarn com.google.android.play.core.tasks.**
