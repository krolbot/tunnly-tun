import org.gradle.api.file.DuplicatesStrategy
import org.gradle.api.tasks.Copy
import org.gradle.api.tasks.bundling.Jar
import org.gradle.api.tasks.bundling.Zip

plugins {
    id("com.android.library")
}

val nativeAar = layout.projectDirectory.file("libs/tunnly-tun-native.aar")
val nativeClassesJar = layout.buildDirectory.file("generated/native/classes.jar")
val wrapperAar = layout.buildDirectory.file("outputs/aar/library-release.aar")

android {
    namespace = "io.tunnly.tun"
    compileSdk = 35

    defaultConfig {
        minSdk = 29
        consumerProguardFiles("consumer-rules.pro")
    }

    buildFeatures {
        buildConfig = false
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    compileOnly(files(nativeClassesJar))
}

val extractNativeClasses by tasks.registering(Copy::class) {
    from({ zipTree(nativeAar.asFile) }) { include("classes.jar") }
    into(nativeClassesJar.map { it.asFile.parentFile })

    doFirst {
        check(nativeAar.asFile.isFile) {
            "Missing generated binding: ${nativeAar.asFile}. Run gomobile bind before packaging."
        }
    }
}

tasks.named("preBuild") {
    dependsOn(extractNativeClasses)
}

val mergeReleaseClasses by tasks.registering(Jar::class) {
    dependsOn("bundleReleaseAar")
    archiveFileName.set("classes.jar")
    destinationDirectory.set(layout.buildDirectory.dir("intermediates/combined-aar/release"))
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE

    doFirst {
        check(nativeAar.asFile.isFile) {
            "Missing generated binding: ${nativeAar.asFile}. Run gomobile bind before packaging."
        }
    }
    from({ zipTree(zipTree(wrapperAar.get().asFile).matching { include("classes.jar") }.singleFile) })
    from({ zipTree(zipTree(nativeAar.asFile).matching { include("classes.jar") }.singleFile) })
    exclude("META-INF/*.SF", "META-INF/*.RSA", "META-INF/*.DSA")
}

tasks.register<Zip>("packageReleaseAar") {
    dependsOn(mergeReleaseClasses)
    archiveFileName.set("tunnly-tun-android.aar")
    destinationDirectory.set(rootProject.layout.projectDirectory.dir("../dist"))
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE

    from({ zipTree(wrapperAar.get().asFile) }) {
        exclude("classes.jar")
    }
    from({ zipTree(nativeAar.asFile) }) {
        exclude("AndroidManifest.xml", "classes.jar", "proguard.txt")
    }
    from(mergeReleaseClasses.flatMap { it.archiveFile })
}
