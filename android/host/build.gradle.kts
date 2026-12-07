// The Android host app (PLAN.md step 6). Built offline by tools/apk.sh, from the plugins
// already in the Gradle cache (the versions Phocid builds with).
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.application") version "8.13.2"
    id("org.jetbrains.kotlin.android") version "2.4.0"
}

android {
    namespace = "zune.host"
    compileSdk = 36

    defaultConfig {
        applicationId = "zune.host"
        minSdk = 33                          // READ_MEDIA_AUDIO
        targetSdk = 36
        versionCode = 1
        versionName = "0.1"
    }
    sourceSets["main"].apply {
        jniLibs.srcDir("build/firmware/jniLibs")      // staged by tools/apk.sh (not in git)
        assets.srcDir("build/firmware/assets")
    }
    packaging {
        jniLibs.useLegacyPackaging = true     // libzrun.so is a program: unpacked to run
        jniLibs.keepDebugSymbols += "**/libzrun.so"   // zrun.py symbolizes its frames
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_21
        targetCompatibility = JavaVersion.VERSION_21
    }
}

kotlin {
    compilerOptions { jvmTarget = JvmTarget.JVM_21 }
}
