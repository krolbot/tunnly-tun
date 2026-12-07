pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        maven { url = uri("../../sdk/maven") }
        google()
        mavenCentral()
    }
}

rootProject.name = "tunnly-tun-example"
include(":app")
