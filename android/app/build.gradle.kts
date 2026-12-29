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
    compileSdk = 36

    defaultConfig {
        applicationId = "local.grapheneanchor.phone"
        minSdk = 36
        targetSdk = 36
        versionCode = 1
        versionName = "1.0"
    }
}

dependencies {
    implementation("androidx.drawerlayout:drawerlayout:1.2.0")
    implementation("com.google.zxing:core:3.6.0")
}
