import groovy.json.JsonSlurper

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
    val inventory = JsonSlurper().parse(rootProject.file("../../sdk/inventory.json")) as Map<*, *>
    implementation(requireNotNull(inventory["mavenCoordinate"] as? String) { "Missing Maven coordinate in SDK inventory" })
}
