pluginManagement {
    repositories {
        google {
            content {
                includeGroupByRegex("com\\.android.*")
                includeGroupByRegex("com\\.google.*")
                includeGroupByRegex("androidx.*")
            }
        }
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "CiphraTun"

include(":core")

// The Android modules need the Android SDK. Keep them out of the build on
// machines that only run the pure-JVM :core tests (CI linters, this repo's
// remote sessions) by exporting CIPHRATUN_JVM_ONLY=1.
if (System.getenv("CIPHRATUN_JVM_ONLY") != "1") {
    include(":ciphra-android")
    include(":app")
}
