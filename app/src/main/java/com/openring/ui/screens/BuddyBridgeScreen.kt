package com.openring.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Link
import androidx.compose.material.icons.filled.Security
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.openring.bridge.BridgeCredentialStore
import com.openring.bridge.BuddyBridgeClient
import kotlinx.coroutines.launch
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun BuddyBridgeScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val store = remember { BridgeCredentialStore(context) }
    val scope = rememberCoroutineScope()
    var pin by remember { mutableStateOf("") }
    var pairingSecret by remember { mutableStateOf("") }
    var paired by remember { mutableStateOf(store.isPaired()) }
    var busy by remember { mutableStateOf(false) }
    var listening by remember { mutableStateOf(false) }
    var appForeground by remember { mutableStateOf(lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) }

    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_START -> appForeground = true
                Lifecycle.Event.ON_STOP -> appForeground = false
                else -> Unit
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }
    var status by remember { mutableStateOf(if (paired) "Paired. Start the phone listener when ready." else "Not paired") }

    LaunchedEffect(listening, paired, appForeground) {
        if (listening && paired && appForeground) {
            status = "Listening for Buddy commands while this screen stays open."
            while (isActive) {
                BuddyBridgeClient.pollOnce(context).onSuccess { result ->
                    if (result != null) status = result
                }.onFailure {
                    status = "Listener error: ${it.message ?: "connection unavailable"}"
                }
                delay(900)
            }
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Buddy Bridge") },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                }
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Icon(Icons.Default.Security, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                        Text("Local-only, pinned TLS", style = MaterialTheme.typography.titleMedium)
                    }
                    Text("OpenRing connects only to https://127.0.0.1:8765. The Buddy server does not listen on Wi-Fi or the internet.")
                    if (!paired) {
                        Text("Start pairing manually in Buddy with: node bridge/src/server.mjs --pair")
                        Text("The terminal displays a certificate pin and a one-time 32-byte secret. Enter them below within 3 minutes. Never share either value.")
                    } else {
                        Text("Pairing is saved in Android Keystore-backed encrypted storage. Start the phone listener, then run node bridge/src/cli.mjs phone.status in Buddy.")
                    }
                }
            }

            if (!paired) {
            Text("Certificate SPKI pin (base64url)", style = MaterialTheme.typography.labelLarge)
            OutlinedTextField(
                value = pin,
                onValueChange = { pin = it.filterNot(Char::isWhitespace) },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                enabled = !busy,
                placeholder = { Text("43-character pin") }
            )
            Text("One-time pairing secret (base64url)", style = MaterialTheme.typography.labelLarge)
            OutlinedTextField(
                value = pairingSecret,
                onValueChange = { pairingSecret = it.filterNot(Char::isWhitespace) },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                enabled = !busy,
                visualTransformation = PasswordVisualTransformation(),
                placeholder = { Text("43-character secret") }
            )
            Button(
                onClick = {
                    scope.launch {
                        busy = true
                        status = "Pairing…"
                        val result = BuddyBridgeClient.pair(context, pin, pairingSecret)
                        pairingSecret = ""
                        busy = false
                        result.onSuccess {
                            paired = true
                            status = "Paired. The one-time secret was not saved."
                            pin = ""
                        }.onFailure {
                            paired = false
                            status = "Pairing failed: ${it.message ?: "request rejected"}"
                        }
                    }
                },
                enabled = !busy && pin.isNotBlank() && pairingSecret.isNotBlank(),
                modifier = Modifier.fillMaxWidth()
            ) {
                if (busy) CircularProgressIndicator() else {
                    Icon(Icons.Default.Link, contentDescription = null)
                    Text("  Pair with Buddy")
                }
            }

            }

            Text(status, style = MaterialTheme.typography.bodyMedium, color = if (status.startsWith("Pairing failed")) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface)

            if (paired) {
                if (!listening) {
                    Button(
                        onClick = { listening = true },
                        enabled = !busy,
                        modifier = Modifier.fillMaxWidth()
                    ) { Text("Start phone listener") }
                } else {
                    OutlinedButton(
                        onClick = { listening = false; status = "Phone listener stopped." },
                        enabled = !busy,
                        modifier = Modifier.fillMaxWidth()
                    ) { Text("Stop phone listener") }
                }
                OutlinedButton(
                    onClick = {
                        scope.launch {
                            busy = true
                            listening = false
                            val result = BuddyBridgeClient.revoke(context)
                            paired = false
                            status = if (result.isSuccess) "Pairing revoked on Buddy." else "Local credentials cleared; Buddy revoke could not be confirmed. Restart the Buddy server to invalidate its in-memory session."
                            busy = false
                        }
                    },
                    enabled = !busy,
                    modifier = Modifier.fillMaxWidth()
                ) { Text("Revoke pairing") }
            }


        }
    }
}
