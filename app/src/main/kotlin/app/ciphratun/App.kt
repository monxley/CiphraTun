package app.ciphratun

import android.app.Application
import app.ciphratun.core.deniability.PinVault
import app.ciphratun.data.AppDatabase
import app.ciphratun.data.AuditRepository
import app.ciphratun.data.ProfileRepository
import app.ciphratun.data.SettingsRepository
import app.ciphratun.data.SubscriptionRepository
import app.ciphratun.security.PassphraseVault
import java.io.File

class App : Application() {

    lateinit var database: AppDatabase
        private set
    lateinit var audit: AuditRepository
        private set
    lateinit var profiles: ProfileRepository
        private set
    lateinit var subscriptions: SubscriptionRepository
        private set
    lateinit var settings: SettingsRepository
        private set

    val vault: PassphraseVault by lazy { PassphraseVault(this) }

    @Volatile
    var databaseReady: Boolean = false
        private set

    @Volatile
    var unlockedNamespace: PinVault.Namespace? = null
        private set

    fun vaultInitialized(): Boolean = vault.initialized()

    fun initializeVault(realPin: CharArray, decoyPin: CharArray) {
        vault.initialize(realPin, decoyPin)
        migrateLegacyIfNeeded()
    }

    /**
     * Opens the sealed database for the namespace [pin] unlocks.
     * The PIN is wiped by the caller after this returns.
     */
    @Synchronized
    fun openDatabase(pin: CharArray): PinVault.Namespace {
        if (databaseReady) return unlockedNamespace ?: PinVault.Namespace.DECOY
        val unlocked = vault.unlock(pin)
            ?: throw IllegalArgumentException("wrong PIN")
        val passphrase = unlocked.masterKey.joinToString("") { "%02x".format(it) }
            .toByteArray(Charsets.US_ASCII)
        unlocked.masterKey.fill(0)
        val dataDir = File(unlocked.dataDir, "db")
        database = AppDatabase.openDir(dataDir, passphrase)
        audit = AuditRepository(database)
        settings = SettingsRepository(database)
        profiles = ProfileRepository(database, audit)
        subscriptions = SubscriptionRepository(database, profiles, audit)
        unlockedNamespace = unlocked.namespace
        if (audit.list(limit = 1).isEmpty()) {
            audit.append("app.init", "sealed database created (${unlocked.namespace.name.lowercase()})")
        }
        databaseReady = true
        return unlocked.namespace
    }

    /** Used by the VPN service when the UI already unlocked the DB. */
    @Synchronized
    fun openDatabase() {
        if (databaseReady) return
        throw IllegalStateException("database is locked; unlock with a PIN first")
    }

    /** Closes and reopens the database (used around backup restore). */
    @Synchronized
    fun reopenDatabase(pin: CharArray) {
        closeDatabase()
        openDatabase(pin)
    }

    @Synchronized
    fun closeDatabase() {
        if (databaseReady) {
            databaseReady = false
            database.close()
        }
        unlockedNamespace = null
    }

    @Synchronized
    fun panicWipe() {
        closeDatabase()
        vault.panicWipe()
        unlockedNamespace = PinVault.Namespace.DECOY
    }

    /**
     * If a pre-PIN install left a Keystore-wrapped vault and a `ciphra/`
     * directory, copy that ciphertext into the real namespace so the
     * upgrade does not drop profiles. The legacy passphrase is stored
     * sealed under the real master after the first real unlock.
     */
    private fun migrateLegacyIfNeeded() {
        val legacyDb = File(filesDir, PassphraseVault.LEGACY_DB)
        if (!legacyDb.isDirectory) return
        val marker = File(vault.root, "legacy.pending")
        marker.writeText("1")
    }
}
