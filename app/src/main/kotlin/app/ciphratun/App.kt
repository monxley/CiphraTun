package app.ciphratun

import android.app.Application
import app.ciphratun.data.AppDatabase
import app.ciphratun.data.AuditRepository
import app.ciphratun.data.ProfileRepository
import app.ciphratun.data.SettingsRepository
import app.ciphratun.data.SubscriptionRepository
import app.ciphratun.security.PassphraseVault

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

    @Volatile
    var databaseReady: Boolean = false
        private set

    /**
     * Opens the sealed database. The passphrase never leaves this call:
     * vault → Argon2id (in the engine) → zeroed.
     */
    @Synchronized
    fun openDatabase() {
        if (databaseReady) return
        val firstRun = !PassphraseVault(this).exists()
        database = AppDatabase.open(filesDir, PassphraseVault(this).getOrCreate())
        audit = AuditRepository(database)
        settings = SettingsRepository(database)
        profiles = ProfileRepository(database, audit)
        subscriptions = SubscriptionRepository(database, profiles, audit)
        if (firstRun) {
            audit.append("app.init", "sealed database created")
        }
        databaseReady = true
    }

    /** Closes and reopens the database (used around backup restore). */
    @Synchronized
    fun reopenDatabase() {
        if (databaseReady) {
            databaseReady = false
            database.close()
        }
        openDatabase()
    }
}
