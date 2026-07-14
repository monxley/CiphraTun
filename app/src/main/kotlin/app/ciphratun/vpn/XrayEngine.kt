package app.ciphratun.vpn

import java.io.File

/**
 * Seam to the Xray core.
 *
 * Xray-core is Go; Android clients embed it as a gomobile AAR. This repo
 * does not vendor that binary — run scripts/fetch-libxray.sh (or build
 * https://github.com/XTLS/libXray with gomobile) and drop the .aar into
 * app/libs/. [GoXrayEngine] binds to it via reflection so the project
 * compiles and the UI runs with or without the artifact present.
 */
interface XrayEngine {
    /** True when the core artifact is present and usable on this build. */
    val isAvailable: Boolean

    val isRunning: Boolean

    /**
     * Starts the core with a full Xray JSON config. [workDir] holds
     * geoip/geosite assets when installed.
     */
    fun start(configJson: String, workDir: File)

    fun stop()
}

/**
 * Reflective binding to the gomobile `libXray` bindings. Method names
 * follow libXray's stable surface (RunXray/StopXray); adjust here if the
 * pinned libXray version renames them — this class is the only place in
 * the app that knows the artifact's API.
 */
class GoXrayEngine : XrayEngine {

    private val libXrayClass: Class<*>? = try {
        Class.forName("libXray.LibXray")
    } catch (_: ClassNotFoundException) {
        null
    }

    override val isAvailable: Boolean get() = libXrayClass != null

    @Volatile
    override var isRunning: Boolean = false
        private set

    override fun start(configJson: String, workDir: File) {
        val cls = libXrayClass
            ?: throw IllegalStateException(
                "Xray core not bundled: add libxray.aar to app/libs/ " +
                    "(see scripts/fetch-libxray.sh)",
            )
        val configFile = File(workDir, "config.json")
        configFile.writeText(configJson)
        // libXray: runXray(datDir string, configPath string) string(error)
        val run = cls.getMethod("runXray", String::class.java, String::class.java)
        val err = run.invoke(null, workDir.absolutePath, configFile.absolutePath) as? String
        if (!err.isNullOrEmpty()) {
            throw IllegalStateException("xray failed to start: $err")
        }
        isRunning = true
    }

    override fun stop() {
        val cls = libXrayClass ?: return
        try {
            val stop = cls.getMethod("stopXray")
            stop.invoke(null)
        } finally {
            isRunning = false
        }
    }
}
