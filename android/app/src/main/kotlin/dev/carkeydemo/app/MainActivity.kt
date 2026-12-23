package dev.carkeydemo.app

import android.Manifest
import android.os.Build
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricPrompt
import androidx.compose.runtime.getValue
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.carkeydemo.protocol.Action
import kotlinx.coroutines.suspendCancellableCoroutine
import java.security.Signature
import kotlin.coroutines.resume

class MainActivity : FragmentActivity() {
    private val controller: KeyController by viewModels()

    private val permissions =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            arrayOf(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT)
        } else {
            arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)
        }

    private val requestPermissions =
        registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { granted ->
            if (granted.values.all { it }) controller.connect()
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            val state by controller.state.collectAsStateWithLifecycle()
            KeyScreen(
                state = state,
                onConnect = { requestPermissions.launch(permissions) },
                onDisconnect = controller::disconnect,
                onPair = { controller.pair() },
                onCodeAnswer = controller::answerCode,
                onCommand = { action -> controller.command(action, ::authorize) },
                onReplay = { controller.replayAttack() },
            )
        }
    }

    private suspend fun authorize(signature: Signature, action: Action): Signature? =
        suspendCancellableCoroutine { continuation ->
            val callback = object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    if (continuation.isActive) continuation.resume(result.cryptoObject?.signature)
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    if (continuation.isActive) continuation.resume(null)
                }
            }
            val prompt = BiometricPrompt(this, ContextCompat.getMainExecutor(this), callback)
            val info = BiometricPrompt.PromptInfo.Builder()
                .setTitle(if (action == Action.UNLOCK) "Unlock the car" else "Lock the car")
                .setNegativeButtonText("Cancel")
                .setAllowedAuthenticators(BIOMETRIC_STRONG)
                .build()
            prompt.authenticate(info, BiometricPrompt.CryptoObject(signature))
            continuation.invokeOnCancellation { runOnUiThread { prompt.cancelAuthentication() } }
        }
}
