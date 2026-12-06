plugins {
    id("com.android.application")
}

android {
    namespace = "io.tunnly.tun.example"
    compileSdk = 35

    defaultConfig {
        applicationId = "io.tunnly.tun.example"
        minSdk = 31
        targetSdk = 35
        versionCode = 1
        versionName = "1.0"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    implementation(files("../../../dist/tunnly-tun-android.aar"))
}
