plugins {
    id("com.android.library")
}

val nativeAar = layout.buildDirectory.file("gomobile/tunnly-tun-native.aar")
val nativeFiles = layout.buildDirectory.dir("generated/native")
val extractNative by tasks.registering(Sync::class) {
    from(zipTree(nativeAar.get().asFile)) {
        include("classes.jar", "jni/**/*.so")
        rename("classes.jar", "tunnly-tun-native.jar")
    }
    into(nativeFiles)
}

android {
    namespace = "io.tunnly.tun"
    compileSdk = 35

    defaultConfig {
        minSdk = 31
        consumerProguardFiles("consumer-rules.pro")
    }

    buildFeatures {
        buildConfig = false
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    sourceSets.named("main") {
        jniLibs.srcDir(nativeFiles.get().dir("jni").asFile)
    }
}

dependencies {
    implementation(files(nativeFiles.map { it.file("tunnly-tun-native.jar") }).builtBy(extractNative))
}

tasks.named("preBuild") {
    dependsOn(extractNative)
}
