// Plugins are declared per-module (versions come from gradle/libs.versions.toml)
// so a JVM-only build of :core (CIPHRATUN_JVM_ONLY=1) never needs to resolve
// the Android Gradle Plugin.
tasks.register("clean", Delete::class) {
    delete(rootProject.layout.buildDirectory)
}
