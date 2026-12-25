import java.util.Locale
import java.util.Properties

plugins {
    id("com.android.application")
    // The Flutter Gradle Plugin must be applied after the Android and Kotlin Gradle plugins.
    id("dev.flutter.flutter-gradle-plugin")
}

val keystoreProperties = Properties()
val keystorePropertiesFile = rootProject.file("key.properties")
if (keystorePropertiesFile.isFile) {
    keystorePropertiesFile.inputStream().use { keystoreProperties.load(it) }
}

fun resolveSigningValue(propKey: String, envKey: String): String? {
    val fromProps = keystoreProperties.getProperty(propKey)?.trim()
    if (!fromProps.isNullOrEmpty()) return fromProps
    val fromEnv = System.getenv(envKey)?.trim()
    return fromEnv?.takeIf { it.isNotEmpty() }
}

val releaseStoreFilePath = resolveSigningValue("storeFile", "S3NOMI_ANDROID_KEYSTORE_PATH")
val releaseStorePassword = resolveSigningValue("storePassword", "S3NOMI_ANDROID_KEYSTORE_PASSWORD")
val releaseKeyAlias = resolveSigningValue("keyAlias", "S3NOMI_ANDROID_KEY_ALIAS")
val releaseKeyPassword = resolveSigningValue("keyPassword", "S3NOMI_ANDROID_KEY_PASSWORD")

val suppliedSigningFields = listOfNotNull(
    releaseStoreFilePath,
    releaseStorePassword,
    releaseKeyAlias,
    releaseKeyPassword,
)
if (suppliedSigningFields.isNotEmpty() && suppliedSigningFields.size < 4) {
    throw GradleException(
        "Incomplete Android release signing configuration: provide all four of " +
            "storeFile/storePassword/keyAlias/keyPassword in android/key.properties " +
            "or S3NOMI_ANDROID_KEYSTORE_PATH / S3NOMI_ANDROID_KEYSTORE_PASSWORD / " +
            "S3NOMI_ANDROID_KEY_ALIAS / S3NOMI_ANDROID_KEY_PASSWORD."
    )
}

val resolvedReleaseStoreFile = releaseStoreFilePath?.let { pathStr ->
    val candidate = File(pathStr)
    if (candidate.isAbsolute) candidate else rootProject.file(pathStr)
}
if (resolvedReleaseStoreFile != null && !resolvedReleaseStoreFile.isFile) {
    throw GradleException(
        "Android release keystore file not found at: ${resolvedReleaseStoreFile.absolutePath}"
    )
}

val hasReleaseKeystore = suppliedSigningFields.size == 4 && resolvedReleaseStoreFile?.isFile == true
val requireReleaseKeystore =
    (System.getenv("S3NOMI_REQUIRE_RELEASE_KEYSTORE")?.trim() in listOf("1", "true", "TRUE")) ||
        (findProperty("requireReleaseKeystore")?.toString()?.trim() in listOf("1", "true", "TRUE"))
val falsyStoreTokens = setOf("", "0", "false", "no", "off")
val isStoreBuild = (System.getenv("S3NOMI_STORE_BUILD")?.trim()?.lowercase(Locale.ROOT)?.let { it !in falsyStoreTokens } == true) ||
    (findProperty("s3nomiStoreBuild")?.toString()?.trim()?.lowercase(Locale.ROOT)?.let { it !in falsyStoreTokens } == true)

android {
    namespace = "com.s3nomi.app"
    compileSdk = flutter.compileSdkVersion
    ndkVersion = flutter.ndkVersion

    sourceSets {
        if (!isStoreBuild) {
            getByName("release").manifest.srcFile("src/sideloadRelease/AndroidManifest.xml")
            getByName("debug").manifest.srcFile("src/sideloadDebugProfile/AndroidManifest.xml")
            getByName("profile").manifest.srcFile("src/sideloadDebugProfile/AndroidManifest.xml")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    defaultConfig {
        applicationId = "com.s3nomi.app"
        minSdk = maxOf(flutter.minSdkVersion, 24)
        targetSdk = flutter.targetSdkVersion
        // Uses the version code from pubspec.yaml. When using split APKs, 1000 * ABI_VERSION
        // is added automatically by Flutter. (https://developer.android.com/studio/build/configure-apk-splits#configure-APK-versions)
        // You can force using the value of versionCode by specifying the `-P force-version-code-ignoring-abi=true`
        // flag during build.
        versionCode = flutter.versionCode
        versionName = flutter.versionName
    }

    signingConfigs {
        if (hasReleaseKeystore) {
            create("release") {
                storeFile = resolvedReleaseStoreFile
                storePassword = releaseStorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
            }
        }
    }

    buildTypes {
        release {
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
            if (hasReleaseKeystore) {
                signingConfig = signingConfigs.getByName("release")
            } else if (requireReleaseKeystore) {
                throw GradleException(
                    "Release keystore is required (S3NOMI_REQUIRE_RELEASE_KEYSTORE=1), " +
                        "but neither android/key.properties nor S3NOMI_ANDROID_* env vars were set."
                )
            } else {
                logger.warn(
                    "WARNING: Android release keystore not configured (android/key.properties or " +
                        "S3NOMI_ANDROID_KEYSTORE_* env vars); falling back to debug signing for " +
                        "local/CI smoke builds only. Set S3NOMI_REQUIRE_RELEASE_KEYSTORE=1 in release pipelines."
                )
                signingConfig = signingConfigs.getByName("debug")
            }
        }
    }

    testOptions {
        unitTests {
            isReturnDefaultValues = true
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
    }
}

flutter {
    source = "../.."
}

dependencies {
    implementation("androidx.activity:activity:1.8.1")
    testImplementation("junit:junit:4.13.2")
    testImplementation(kotlin("test-junit"))
}
