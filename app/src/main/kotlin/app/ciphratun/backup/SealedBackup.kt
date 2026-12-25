package app.ciphratun.backup

import app.ciphratun.data.AppDatabase
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream

/**
 * Sealed backup: exports the Ciphra data directory as-is.
 *
 * Because Ciphra encrypts at rest by construction, the exported archive
 * is already ciphertext — values, column names and table names included —
 * so it is safe to drop into any cloud storage. There is no plaintext
 * "export to JSON" path in this app at all, by design.
 *
 * Restoring on the same device works directly (the passphrase is wrapped
 * in this device's Keystore). Moving to a new device also requires the
 * vault passphrase itself — surfaced in Settings as "Show recovery key" —
 * because hardware-backed keys never leave the device.
 */
object SealedBackup {

    fun export(baseDir: File, out: OutputStream) {
        val nsDir = File(baseDir, "ciphra-ns")
        val dataDir = if (nsDir.isDirectory) nsDir else File(baseDir, AppDatabase.DIR_NAME)
        require(dataDir.isDirectory) { "no database directory to export" }
        ZipOutputStream(out).use { zip ->
            dataDir.walkTopDown().filter { it.isFile }.forEach { file ->
                zip.putNextEntry(ZipEntry(file.relativeTo(dataDir).path))
                file.inputStream().use { it.copyTo(zip) }
                zip.closeEntry()
            }
        }
    }

    /**
     * Unpacks an exported archive into the data directory. Call only while
     * the database is closed; the previous directory is replaced atomically
     * (restore lands in a temp dir first, swap happens on success).
     */
    fun restore(baseDir: File, input: InputStream) {
        val nsDir = File(baseDir, "ciphra-ns")
        val dataDir = if (nsDir.isDirectory || !File(baseDir, AppDatabase.DIR_NAME).isDirectory) {
            nsDir
        } else {
            File(baseDir, AppDatabase.DIR_NAME)
        }
        val staging = File(baseDir, "${dataDir.name}.restore-tmp")
        staging.deleteRecursively()
        staging.mkdirs()

        ZipInputStream(input).use { zip ->
            var entry = zip.nextEntry
            while (entry != null) {
                if (!entry.isDirectory) {
                    val target = File(staging, entry.name)
                    // Defend against zip-slip: entries must stay inside staging.
                    if (!target.canonicalPath.startsWith(staging.canonicalPath + File.separator)) {
                        staging.deleteRecursively()
                        throw SecurityException("archive entry escapes target directory: ${entry.name}")
                    }
                    target.parentFile?.mkdirs()
                    target.outputStream().use { zip.copyTo(it) }
                }
                zip.closeEntry()
                entry = zip.nextEntry
            }
        }

        val old = File(baseDir, "${dataDir.name}.old")
        old.deleteRecursively()
        if (dataDir.exists() && !dataDir.renameTo(old)) {
            staging.deleteRecursively()
            throw IllegalStateException("could not move current database aside")
        }
        if (!staging.renameTo(dataDir)) {
            old.renameTo(dataDir) // roll back
            staging.deleteRecursively()
            throw IllegalStateException("could not activate restored database")
        }
        old.deleteRecursively()
    }
}
