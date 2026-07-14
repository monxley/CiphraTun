package app.ciphratun.ciphra

/** Raw JNI surface; use [CiphraDb] instead. */
internal object CiphraNative {
    init {
        System.loadLibrary("ciphra")
        System.loadLibrary("ciphrajni")
    }

    @JvmStatic external fun version(): String
    @JvmStatic external fun open(dataDir: String, passphrase: ByteArray): Long
    @JvmStatic external fun openRemote(addr: String, passphrase: ByteArray, serverKeyHex: String?): Long
    @JvmStatic external fun execute(handle: Long, sql: String): String
    @JvmStatic external fun close(handle: Long)
}
