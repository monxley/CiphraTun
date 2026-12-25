package app.ciphratun.ui

import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Bolt
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledIconButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import app.ciphratun.core.model.Profile
import app.ciphratun.vpn.CiphraTunService
import java.text.DateFormat
import java.util.Date

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AppScaffold(
    viewModel: MainViewModel,
    onConnect: (Long) -> Unit,
    onDisconnect: () -> Unit,
    onExportBackup: () -> Unit,
    onImportBackup: () -> Unit,
    onPanicWipe: () -> Unit,
) {
    val state by viewModel.state.collectAsState()
    var tab by remember { mutableIntStateOf(0) }
    val snackbarHost = remember { SnackbarHostState() }

    LaunchedEffect(state.snackbar) {
        state.snackbar?.let {
            snackbarHost.showSnackbar(it)
            viewModel.consumeSnackbar()
        }
    }

    Scaffold(
        snackbarHost = { SnackbarHost(snackbarHost) },
        bottomBar = {
            NavigationBar {
                NavigationBarItem(tab == 0, { tab = 0 }, { Icon(Icons.Filled.Home, null) }, label = { Text("Home") })
                NavigationBarItem(tab == 1, { tab = 1 }, { Icon(Icons.Filled.Dns, null) }, label = { Text("Servers") })
                NavigationBarItem(tab == 2, { tab = 2 }, { Icon(Icons.Filled.Refresh, null) }, label = { Text("Subs") })
                NavigationBarItem(tab == 3, { tab = 3 }, { Icon(Icons.Filled.History, null) }, label = { Text("Audit") })
                NavigationBarItem(tab == 4, { tab = 4 }, { Icon(Icons.Filled.Settings, null) }, label = { Text("Settings") })
            }
        },
    ) { padding ->
        Column(Modifier.padding(padding).fillMaxSize()) {
            if (!state.ready) {
                PinGate(viewModel)
            } else {
                when (tab) {
                    0 -> HomeScreen(state, viewModel, onConnect, onDisconnect)
                    1 -> ProfilesScreen(state, viewModel)
                    2 -> SubscriptionsScreen(state, viewModel)
                    3 -> AuditScreen(state)
                    4 -> SettingsScreen(state, viewModel, onExportBackup, onImportBackup, onPanicWipe)
                    else -> HomeScreen(state, viewModel, onConnect, onDisconnect)
                }
            }
        }
    }
}

@Composable
private fun PinGate(viewModel: MainViewModel) {
    val setup = !viewModel.vaultInitialized()
    var pin by remember { mutableStateOf("") }
    var decoy by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }

    Column(
        Modifier.fillMaxSize().padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Text(
            if (setup) "Set real and decoy PINs" else "Enter PIN",
            style = MaterialTheme.typography.titleLarge,
        )
        Spacer(Modifier.height(8.dp))
        Text(
            if (setup) {
                "The decoy PIN opens a clean profile. The real PIN opens the hidden namespace."
            } else {
                "Hardware-bound Argon2id unlock. Wrong PINs reveal nothing about a hidden profile."
            },
            style = MaterialTheme.typography.bodySmall,
        )
        Spacer(Modifier.height(16.dp))
        OutlinedTextField(
            pin, { pin = it },
            label = { Text(if (setup) "Real PIN" else "PIN") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        if (setup) {
            Spacer(Modifier.height(8.dp))
            OutlinedTextField(
                decoy, { decoy = it },
                label = { Text("Decoy PIN") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
        }
        Spacer(Modifier.height(16.dp))
        Button(
            onClick = {
                busy = true
                if (setup) viewModel.setupPins(pin, decoy) else viewModel.initialize(pin)
            },
            enabled = pin.isNotBlank() && (!setup || (decoy.isNotBlank() && decoy != pin)) && !busy,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(if (setup) "Create vault" else "Unlock")
        }
    }
}

@Composable
private fun HomeScreen(
    state: MainViewModel.UiState,
    viewModel: MainViewModel,
    onConnect: (Long) -> Unit,
    onDisconnect: () -> Unit,
) {
    val selected = state.profiles.firstOrNull { it.id == state.selectedProfileId }
        ?: state.profiles.firstOrNull()
    val connected = state.tunnel is CiphraTunService.TunnelState.Connected

    Column(
        Modifier.fillMaxSize().padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Icon(
            Icons.Filled.Shield, null,
            modifier = Modifier.size(64.dp),
            tint = if (connected) MaterialTheme.colorScheme.primary
            else MaterialTheme.colorScheme.onSurface.copy(alpha = 0.4f),
        )
        Spacer(Modifier.height(8.dp))
        Text(
            when (val t = state.tunnel) {
                is CiphraTunService.TunnelState.Connected ->
                    "Connected — ${t.profileName}" + if (t.transport.isNotBlank()) " · ${t.transport}" else ""
                is CiphraTunService.TunnelState.Error -> "Error: ${t.message}"
                else -> "Disconnected"
            },
            style = MaterialTheme.typography.titleMedium,
        )
        Spacer(Modifier.height(24.dp))

        FilledIconButton(
            onClick = {
                if (connected) onDisconnect()
                else selected?.let { onConnect(it.id) }
            },
            modifier = Modifier.size(96.dp),
            enabled = connected || selected != null,
        ) {
            Icon(Icons.Filled.PowerSettingsNew, null, Modifier.size(48.dp))
        }
        Spacer(Modifier.height(24.dp))

        selected?.let { p ->
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp)) {
                    Text(p.name, style = MaterialTheme.typography.titleSmall)
                    Text(
                        "${p.protocol.scheme} · ${p.network} · ${p.security}" +
                            if (p.latencyMs >= 0) " · ${p.latencyMs} ms" else "",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        } ?: Text("Add a server on the Servers tab", style = MaterialTheme.typography.bodyMedium)

        Spacer(Modifier.height(16.dp))
        Text(
            "Profiles, subscriptions and history are sealed inside Ciphra — " +
                "nothing on this device stores them in plaintext.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f),
        )
    }
}

@Composable
private fun ProfilesScreen(state: MainViewModel.UiState, viewModel: MainViewModel) {
    val context = LocalContext.current

    Column(Modifier.fillMaxSize()) {
        Row(
            Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text("Servers", style = MaterialTheme.typography.titleLarge)
            Row {
                IconButton(onClick = { viewModel.pingAll() }) {
                    Icon(Icons.Filled.Bolt, contentDescription = "Test all")
                }
                IconButton(onClick = {
                    val clip = (context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager)
                        .primaryClip?.getItemAt(0)?.coerceToText(context)?.toString()
                    if (clip.isNullOrBlank()) viewModel.notify("Clipboard is empty")
                    else viewModel.importShareLinks(clip)
                }) {
                    Icon(Icons.Filled.ContentPaste, contentDescription = "Import from clipboard")
                }
            }
        }
        HorizontalDivider()
        LazyColumn(Modifier.fillMaxSize()) {
            items(state.profiles, key = { it.id }) { p ->
                ProfileRow(
                    profile = p,
                    selected = p.id == state.selectedProfileId,
                    onSelect = { viewModel.selectProfile(p.id) },
                    onPing = { viewModel.pingProfile(p) },
                    onShare = {
                        val link = viewModel.shareLinkFor(p)
                        val send = android.content.Intent(android.content.Intent.ACTION_SEND)
                            .setType("text/plain")
                            .putExtra(android.content.Intent.EXTRA_TEXT, link)
                        context.startActivity(android.content.Intent.createChooser(send, p.name))
                    },
                    onDelete = { viewModel.deleteProfile(p.id) },
                )
                HorizontalDivider()
            }
        }
    }
}

@Composable
private fun ProfileRow(
    profile: Profile,
    selected: Boolean,
    onSelect: () -> Unit,
    onPing: () -> Unit,
    onShare: () -> Unit,
    onDelete: () -> Unit,
) {
    Row(
        Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        RadioButton(selected = selected, onClick = onSelect)
        Column(Modifier.weight(1f)) {
            Text(profile.name, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(
                "${profile.protocol.scheme} · ${profile.host}:${profile.port}" +
                    if (profile.latencyMs >= 0) " · ${profile.latencyMs} ms" else "",
                style = MaterialTheme.typography.bodySmall,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        IconButton(onClick = onPing) { Icon(Icons.Filled.Bolt, "Ping") }
        IconButton(onClick = onShare) { Icon(Icons.Filled.Share, "Share") }
        IconButton(onClick = onDelete) { Icon(Icons.Filled.Delete, "Delete") }
    }
}

@Composable
private fun SubscriptionsScreen(state: MainViewModel.UiState, viewModel: MainViewModel) {
    var showAdd by remember { mutableStateOf(false) }

    Column(Modifier.fillMaxSize()) {
        Row(
            Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text("Subscriptions", style = MaterialTheme.typography.titleLarge)
            IconButton(onClick = { showAdd = true }) { Icon(Icons.Filled.Add, "Add") }
        }
        HorizontalDivider()
        LazyColumn {
            items(state.subscriptions, key = { it.id }) { sub ->
                Row(
                    Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(sub.name)
                        Text(
                            if (sub.lastUpdate > 0) {
                                "updated " + DateFormat.getDateTimeInstance().format(Date(sub.lastUpdate))
                            } else "never updated",
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    IconButton(onClick = { viewModel.refreshSubscription(sub) }) {
                        Icon(Icons.Filled.Refresh, "Refresh")
                    }
                    IconButton(onClick = { viewModel.deleteSubscription(sub.id) }) {
                        Icon(Icons.Filled.Delete, "Delete")
                    }
                }
                HorizontalDivider()
            }
        }
    }

    if (showAdd) {
        var name by remember { mutableStateOf("") }
        var url by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showAdd = false },
            title = { Text("Add subscription") },
            text = {
                Column {
                    OutlinedTextField(name, { name = it }, label = { Text("Name") }, singleLine = true)
                    Spacer(Modifier.height(8.dp))
                    OutlinedTextField(url, { url = it }, label = { Text("URL") }, singleLine = true)
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        viewModel.addSubscription(name.ifBlank { "Subscription" }, url)
                        showAdd = false
                    },
                    enabled = url.startsWith("http"),
                ) { Text("Add") }
            },
            dismissButton = { TextButton({ showAdd = false }) { Text("Cancel") } },
        )
    }
}

@Composable
private fun AuditScreen(state: MainViewModel.UiState) {
    Column(Modifier.fillMaxSize()) {
        Column(Modifier.padding(16.dp)) {
            Text("Audit log", style = MaterialTheme.typography.titleLarge)
            Text(
                "Every configuration change is appended to Ciphra's tamper-evident " +
                    "hash chain in the same atomic commit as the change itself.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f),
            )
        }
        HorizontalDivider()
        LazyColumn {
            items(state.auditEntries, key = { it.id }) { entry ->
                Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 6.dp)) {
                    Row(horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
                        Text(entry.event, style = MaterialTheme.typography.labelLarge, fontFamily = FontFamily.Monospace)
                        Text(
                            DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.MEDIUM).format(Date(entry.ts)),
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    Text(entry.details, style = MaterialTheme.typography.bodySmall, maxLines = 2, overflow = TextOverflow.Ellipsis)
                }
                HorizontalDivider()
            }
        }
    }
}

@Composable
private fun SettingsScreen(
    state: MainViewModel.UiState,
    viewModel: MainViewModel,
    onExportBackup: () -> Unit,
    onImportBackup: () -> Unit,
    onPanicWipe: () -> Unit,
) {
    val context = LocalContext.current
    var s by remember(state.tunnelSettings) { mutableStateOf(state.tunnelSettings) }
    var appLock by remember {
        mutableStateOf(
            context.getSharedPreferences("ui", Context.MODE_PRIVATE).getBoolean("app_lock", false),
        )
    }

    LazyColumn(Modifier.fillMaxSize().padding(16.dp)) {
        item {
            Text("Settings", style = MaterialTheme.typography.titleLarge)
            Spacer(Modifier.height(12.dp))

            SettingSwitch("Bypass LAN", s.bypassLan) { s = s.copy(bypassLan = it) }
            SettingSwitch("Block ads (geosite)", s.blockAds) { s = s.copy(blockAds = it) }
            SettingSwitch("Kill switch (block non-VPN traffic)", s.killSwitch) { s = s.copy(killSwitch = it) }
            SettingSwitch("Traffic sniffing", s.sniffing) { s = s.copy(sniffing = it) }
            SettingSwitch("Auto-failover (AmneziaWG → Reality → xHTTP)", s.autoFailover) {
                s = s.copy(autoFailover = it)
            }

            Spacer(Modifier.height(8.dp))
            Text("Traffic morphing profile", style = MaterialTheme.typography.bodyMedium)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf("off", "quic-chrome", "https-chrome").forEach { id ->
                    TextButton(onClick = { s = s.copy(morphProfileId = id) }) {
                        Text(if (s.morphProfileId == id) "[$id]" else id)
                    }
                }
            }
            OutlinedTextField(
                s.bypassDomains.joinToString(","),
                { v -> s = s.copy(bypassDomains = v.split(',').map { it.trim() }.filter { it.isNotEmpty() }.toSet()) },
                label = { Text("Bypass domains (comma-separated)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )

            Spacer(Modifier.height(8.dp))
            OutlinedTextField(
                s.dnsServer, { s = s.copy(dnsServer = it) },
                label = { Text("DNS server") }, singleLine = true, modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(8.dp))
            OutlinedTextField(
                s.socksPort.toString(),
                { v -> v.toIntOrNull()?.let { p -> s = s.copy(socksPort = p) } },
                label = { Text("Local SOCKS port") }, singleLine = true, modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(12.dp))
            Button(onClick = { viewModel.saveSettings(s) }, modifier = Modifier.fillMaxWidth()) {
                Text("Save tunnel settings")
            }

            Spacer(Modifier.height(24.dp))
            Text("Security", style = MaterialTheme.typography.titleMedium)
            SettingSwitch("App lock (biometric / device credential)", appLock) { enabled ->
                appLock = enabled
                context.getSharedPreferences("ui", Context.MODE_PRIVATE)
                    .edit().putBoolean("app_lock", enabled).apply()
            }
            Spacer(Modifier.height(8.dp))
            Text(
                "Namespace: ${state.namespace.ifBlank { "locked" }}. Panic wipe destroys the real " +
                    "Keystore key and falls back to the decoy profile.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f),
            )
            Spacer(Modifier.height(8.dp))
            Button(onClick = onPanicWipe, modifier = Modifier.fillMaxWidth()) {
                Text("Panic wipe")
            }

            Spacer(Modifier.height(24.dp))
            Text("Sealed backup", style = MaterialTheme.typography.titleMedium)
            Text(
                "The export is the encrypted Ciphra directory itself — safe to keep anywhere. " +
                    "It restores on this device; the key never leaves the hardware Keystore.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f),
            )
            Spacer(Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = onExportBackup) { Text("Export") }
                Button(onClick = onImportBackup) { Text("Restore") }
            }
            Spacer(Modifier.height(24.dp))
        }
    }
}

@Composable
private fun SettingSwitch(label: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(
        Modifier.fillMaxWidth().padding(vertical = 4.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(label, Modifier.weight(1f))
        Switch(checked = checked, onCheckedChange = onChange)
    }
}
