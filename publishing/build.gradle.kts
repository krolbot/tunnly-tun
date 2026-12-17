import org.gradle.api.publish.maven.MavenPublication

plugins {
    `maven-publish`
}

val sdkVersion = providers.gradleProperty("sdkVersion").orElse("0.1.0").get()
val sourceRevision = providers.gradleProperty("sourceRevision")
    .orElse(providers.fileContents(layout.projectDirectory.file("source.properties")).asText.map {
        it.lineSequence().first { line -> line.startsWith("sourceCommit=") }.substringAfter("=")
    })
    .get()
val prebuiltAar = file(
    providers.gradleProperty("prebuiltAar").orElse("../dist/release/tunnly-tun-android-$sdkVersion.aar").get()
)
val githubUser = providers.gradleProperty("gpr.user").orElse(providers.environmentVariable("GITHUB_ACTOR"))
    .orElse(providers.environmentVariable("GITHUB_USERNAME"))
val githubToken = providers.gradleProperty("gpr.key").orElse(providers.environmentVariable("GITHUB_TOKEN"))

publishing {
    publications {
        create<MavenPublication>("github") {
            groupId = "io.tunnly.tun"
            artifactId = "tunnly-tun-android"
            version = sdkVersion
            artifact(prebuiltAar) {
                extension = "aar"
            }
            pom {
                packaging = "aar"
                name.set("Tunnly Tun Android")
                description.set("Prebuilt Tunnly Tun Android SDK")
                url.set("https://github.com/krolbot/tunnly-tun")
                licenses {
                    license {
                        name.set("Apache License, Version 2.0")
                        url.set("https://www.apache.org/licenses/LICENSE-2.0.txt")
                        distribution.set("repo")
                    }
                }
                scm {
                    connection.set("scm:git:https://github.com/krolbot/tunnly-tun.git")
                    developerConnection.set("scm:git:ssh://git@github.com/krolbot/tunnly-tun.git")
                    url.set("https://github.com/krolbot/tunnly-tun")
                    tag.set(sourceRevision)
                }
                properties.set(mapOf("source.revision" to sourceRevision))
                withXml {
                    val dependencies = asNode().appendNode("dependencies")
                    dependencies.appendNode("dependency").also {
                        it.appendNode("groupId", "org.jetbrains.kotlin")
                        it.appendNode("artifactId", "kotlin-stdlib")
                        it.appendNode("version", "2.2.10")
                        it.appendNode("scope", "runtime")
                    }
                }
            }
        }
    }
    repositories {
        maven {
            name = "GitHubPackages"
            url = uri("https://maven.pkg.github.com/krolbot/tunnly-tun")
            credentials {
                username = githubUser.orNull ?: error("Set GITHUB_ACTOR or GITHUB_USERNAME")
                password = githubToken.orNull ?: error("Set GITHUB_TOKEN")
            }
        }
    }
}

tasks.withType<org.gradle.api.publish.maven.tasks.PublishToMavenRepository>().configureEach {
    doFirst {
        check(prebuiltAar.exists()) { "Prebuilt AAR not found: $prebuiltAar" }
    }
}
