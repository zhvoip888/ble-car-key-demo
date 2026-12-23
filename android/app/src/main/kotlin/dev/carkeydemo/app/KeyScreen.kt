package dev.carkeydemo.app

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import dev.carkeydemo.protocol.Action

@Composable
fun KeyScreen(
    state: UiState,
    onConnect: () -> Unit,
    onDisconnect: () -> Unit,
    onPair: () -> Unit,
    onCodeAnswer: (Boolean) -> Unit,
    onCommand: (Action) -> Unit,
    onReplay: () -> Unit,
) {
    MaterialTheme {
        Surface(Modifier.fillMaxSize()) {
            Column(
                Modifier.safeDrawingPadding().padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                val doors = when (state.locked) {
                    null -> "Doors: unknown"
                    true -> "Doors: locked"
                    false -> "Doors: unlocked"
                }
                Text(doors, style = MaterialTheme.typography.headlineMedium, modifier = Modifier.semantics { heading() })
                // A live region, so a screen reader announces each change.
                Text(state.message, Modifier.semantics { liveRegion = LiveRegionMode.Polite })

                val ready = state.connected && !state.busy
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (state.connected) {
                        OutlinedButton(onDisconnect) { Text("Disconnect") }
                    } else {
                        Button(onConnect, enabled = !state.busy) { Text("Connect") }
                    }
                    OutlinedButton(onPair, enabled = ready) { Text(if (state.paired) "Pair again" else "Pair") }
                }
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    val canCommand = ready && state.paired
                    Button({ onCommand(Action.UNLOCK) }, Modifier.weight(1f), enabled = canCommand) { Text("Unlock") }
                    Button({ onCommand(Action.LOCK) }, Modifier.weight(1f), enabled = canCommand) { Text("Lock") }
                }
                OutlinedButton(onReplay, Modifier.fillMaxWidth(), enabled = ready && state.canReplay) {
                    Text("Replay attack")
                }

                Text(
                    "Messages, newest first",
                    style = MaterialTheme.typography.titleMedium,
                    modifier = Modifier.padding(top = 8.dp).semantics { heading() },
                )
                LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    items(state.log, key = { it.id }) { MessageCard(it) }
                }
            }
        }
        state.pairingCode?.let { PairingDialog(it, onCodeAnswer) }
    }
}

@Composable
private fun MessageCard(entry: LogEntry) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp)) {
            Text(entry.title, style = MaterialTheme.typography.titleSmall)
            entry.fields.forEach { (name, value) ->
                Text("$name: $value", style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
            }
        }
    }
}

@Composable
private fun PairingDialog(code: String, onAnswer: (Boolean) -> Unit) {
    AlertDialog(
        onDismissRequest = { onAnswer(false) },
        title = { Text("Compare the codes") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    code,
                    style = MaterialTheme.typography.displaySmall,
                    // Read as separate digits, not as one number.
                    modifier = Modifier.semantics { contentDescription = code.toList().joinToString(" ") },
                )
                Text("Does the car's console show the same code?")
            }
        },
        confirmButton = { TextButton({ onAnswer(true) }) { Text("Codes match") } },
        dismissButton = { TextButton({ onAnswer(false) }) { Text("Cancel") } },
    )
}
