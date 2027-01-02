buildscript {
    dependencies {
        classpath("org.jetbrains.kotlin:kotlin-gradle-plugin:2.4.20")
    }
}

plugins {
    id("com.android.application") version "9.3.1"
}

android {
    namespace = "local.grapheneanchor.phone"
    compileSdk {
        version = release(36) { minorApiLevel = 1 }
    }

    buildFeatures {
        buildConfig = true
    }

    defaultConfig {
        applicationId = "local.grapheneanchor.phone"
        minSdk = 36
        targetSdk = 36
        versionCode = 6
        versionName = "1.0.1"
    }
}

dependencies {
    implementation("androidx.drawerlayout:drawerlayout:1.2.0")
    implementation("com.google.zxing:core:3.6.0")
    testImplementation("junit:junit:4.13.2")
}
