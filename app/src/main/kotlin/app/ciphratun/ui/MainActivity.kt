package app.ciphratun.ui

import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_WEAK
import androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import app.ciphratun.App
import app.ciphratun.R
import app.ciphratun.backup.SealedBackup
import app.ciphratun.vpn.CiphraTunService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.GlobalScope
import kotlinx.coroutines.launch

class MainActivity : FragmentActivity() {

    private val viewModel: MainViewModel by viewModels()

    private var pendingProfileId: Long = 0

    private val vpnPermission = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            startTunnel(pendingProfileId)
        } else {
            viewModel.notify("VPN permission denied")
        }
    }

    private val exportBackup = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/zip"),
    ) { uri ->
        if (uri == null) return@registerForActivityResult
        val app = application as App
        @Suppress("OPT_IN_USAGE")
        GlobalScope.launch(Dispatchers.IO) {
            try {
                contentResolver.openOutputStream(uri)?.use { out ->
                    SealedBackup.export(filesDir, out)
                }
                app.audit.append("backup.export", "sealed snapshot exported")
                viewModel.notify("Sealed backup exported")
            } catch (e: Exception) {
                viewModel.notify("Backup failed: ${e.message}")
            }
        }
    }

    private val importBackup = registerForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri == null) return@registerForActivityResult
        val app = application as App
        @Suppress("OPT_IN_USAGE")
        GlobalScope.launch(Dispatchers.IO) {
            try {
                stopTunnel()
                contentResolver.openInputStream(uri)?.use { input ->
                    SealedBackup.restore(filesDir, input)
                }
                app.closeDatabase()
                viewModel.notify("Backup restored — unlock with your PIN")
            } catch (e: Exception) {
                viewModel.notify("Restore failed: ${e.message}")
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        setContent {
            CiphraTunTheme {
                AppScaffold(
                    viewModel = viewModel,
                    onConnect = ::requestTunnel,
                    onDisconnect = ::stopTunnel,
                    onExportBackup = { exportBackup.launch("ciphratun-backup.zip") },
                    onImportBackup = { importBackup.launch(arrayOf("application/zip")) },
                    onPanicWipe = {
                        stopTunnel()
                        viewModel.panicWipe()
                    },
                )
            }
        }

        // App lock: gate the UI behind device biometrics/credential before
        // the sealed database is opened. The flag itself is not a secret.
        val lockEnabled = getSharedPreferences("ui", MODE_PRIVATE)
            .getBoolean("app_lock", false)
        if (lockEnabled && canAuthenticate()) {
            showLockPrompt()
        }

        handleShareIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleShareIntent(intent)
    }

    private fun handleShareIntent(intent: Intent?) {
        val data = intent?.data?.toString() ?: return
        if (data.contains("://")) {
            viewModel.importShareLinks(data)
        }
    }

    private fun canAuthenticate(): Boolean =
        BiometricManager.from(this)
            .canAuthenticate(BIOMETRIC_WEAK or DEVICE_CREDENTIAL) ==
            BiometricManager.BIOMETRIC_SUCCESS

    private fun showLockPrompt() {
        val prompt = BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    // PIN unlock still required after the biometric gate.
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    finish()
                }
            },
        )
        prompt.authenticate(
            BiometricPrompt.PromptInfo.Builder()
                .setTitle(getString(R.string.unlock_title))
                .setSubtitle(getString(R.string.unlock_subtitle))
                .setAllowedAuthenticators(BIOMETRIC_WEAK or DEVICE_CREDENTIAL)
                .build(),
        )
    }

    fun requestTunnel(profileId: Long) {
        pendingProfileId = profileId
        val prepare = VpnService.prepare(this)
        if (prepare != null) {
            vpnPermission.launch(prepare)
        } else {
            startTunnel(profileId)
        }
    }

    private fun startTunnel(profileId: Long) {
        startForegroundService(
            Intent(this, CiphraTunService::class.java)
                .setAction(CiphraTunService.ACTION_CONNECT)
                .putExtra(CiphraTunService.EXTRA_PROFILE_ID, profileId),
        )
    }

    private fun stopTunnel() {
        startService(
            Intent(this, CiphraTunService::class.java)
                .setAction(CiphraTunService.ACTION_DISCONNECT),
        )
    }
}
