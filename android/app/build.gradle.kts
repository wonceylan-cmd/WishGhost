plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.serialization)
}

val buildUniversalApk = providers.gradleProperty("universalApk")
    .map { it.equals("true", ignoreCase = true) }
    .orElse(false)
    .get()

// 临时签名开关：通过 -PreleaseDebugSign=true 让 release buildType 使用本地 debug keystore
// 签名，以匹配手机现装包的证书指纹（不落盘任何密钥口令）。
val releaseDebugSign = providers.gradleProperty("releaseDebugSign")
    .map { it.equals("true", ignoreCase = true) }
    .orElse(false)
    .get()

android {
    namespace = "io.github.wonceylan.wishghost"
    // 本地 Android SDK 已安装 platforms/android-36 与 build-tools/36.0.0，配合 AGP 8.10.1 使用 compileSdk 36
    compileSdk = 36
    buildToolsVersion = "36.0.0"

    defaultConfig {
        applicationId = "io.github.wonceylan.wishghost"
        minSdk = 29
        targetSdk = 35
        versionCode = 72
        versionName = "0.6.14"

        // ABI 瘦身：默认仅打包 arm64-v8a，剔除 armeabi-v7a/x86/x86_64 的 ML Kit .so（约减少 30 MB）。
        // 恢复全 ABI（universal）构建方式：传入 -PuniversalApk=true，例如：
        //   ./gradlew :app:assembleDebug -PuniversalApk=true
        //   ./gradlew :app:assembleRelease -PuniversalApk=true
        if (!buildUniversalApk) {
            ndk {
                abiFilters.add("arm64-v8a")
            }
        }

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            if (releaseDebugSign) {
                signingConfig = signingConfigs.getByName("debug")
            }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        aidl = true
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.activity.ktx)
    implementation(libs.okhttp)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.shizuku.api)
    implementation(libs.shizuku.provider)
    implementation(libs.dhizuku.api)
    implementation(libs.hiddenapibypass)
    implementation(libs.mlkit.text.recognition.chinese)
    implementation(libs.zxing.core)

    testImplementation(libs.junit)
}
