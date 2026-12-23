package dev.carkeydemo.app

import android.app.Application
import android.util.Base64
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import dev.carkeydemo.protocol.Action
import dev.carkeydemo.protocol.Crypto
import dev.carkeydemo.protocol.Frame
import dev.carkeydemo.protocol.Messages
import dev.carkeydemo.protocol.ProtocolException
import dev.carkeydemo.protocol.Status
import dev.carkeydemo.protocol.describe
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.security.SecureRandom
import java.security.Signature

data class LogEntry(val id: Int, val title: String, val fields: List<Pair<String, String>>)

data class UiState(
    val connected: Boolean = false,
    val busy: Boolean = false,
    val paired: Boolean = false,
    /** Null until the car reports it. */
    val locked: Boolean? = null,
    val canReplay: Boolean = false,
    /** Shown while the user compares pairing codes. */
    val pairingCode: String? = null,
    val message: String = "Not connected",
    val log: List<LogEntry> = emptyList(),
)

/** Asks the user for a biometric check and returns the approved signature, or null if cancelled. */
typealias Authorize = suspend (Signature, Action) -> Signature?

class KeyController(application: Application) : AndroidViewModel(application) {
    private val phoneKey = PhoneKey(application)
    private val prefs = application.getSharedPreferences("car", 0)
    private val random = SecureRandom()

    private val _state = MutableStateFlow(UiState(paired = phoneKey.exists && carPublicKey() != null))
    val state = _state.asStateFlow()

    private val link = CarLink(application, viewModelScope) {
        _state.update { it.copy(connected = false, locked = null, message = "Disconnected") }
    }

    private var lastCommand: Frame? = null
    private var codeDecision: CompletableDeferred<Boolean>? = null
    private var nextLogId = 0

    fun connect() = run("Connecting") {
        link.connect()
        _state.update { it.copy(connected = true) }
        "Connected"
    }

    fun disconnect() {
        link.close()
        _state.update { it.copy(connected = false, locked = null, message = "Disconnected") }
    }

    fun pair() = run("Pairing") {
        // A new key for each pairing, so an old car cannot recognize the phone.
        phoneKey.create()
        prefs.edit().remove(CAR_KEY).apply()
        lastCommand = null
        _state.update { it.copy(paired = false, canReplay = false) }

        val publicKey = phoneKey.publicKey()
        val nonce = newNonce()
        val car = Messages.parsePairCar(exchange(Messages.pairCommit(Crypto.commitment(publicKey, nonce))))
        send(Messages.pairReveal(publicKey, nonce))

        val decision = CompletableDeferred<Boolean>()
        codeDecision = decision
        val code = Crypto.pairingCode(publicKey, car.carPublicKey, nonce, car.carNonce)
        _state.update { it.copy(pairingCode = code, message = "Compare the codes") }
        val matches = decision.await()
        if (!matches) {
            disconnect()
            throw ProtocolException("Pairing cancelled")
        }

        _state.update { it.copy(message = "Press button 1 on the car") }
        val status = Messages.parsePairResult(receive(PAIRING_TIMEOUT_MS))
        if (status != Status.OK) throw ProtocolException("Car: ${status.text}")

        prefs.edit().putString(CAR_KEY, Base64.encodeToString(car.carPublicKey, Base64.NO_WRAP)).apply()
        _state.update { it.copy(paired = true) }
        "Paired"
    }

    fun answerCode(matches: Boolean) {
        _state.update { it.copy(pairingCode = null) }
        codeDecision?.complete(matches)
    }

    fun command(action: Action, authorize: Authorize) = run("Waiting for the car") {
        val carKey = carPublicKey() ?: throw ProtocolException("Pair first")
        val keyId = Crypto.keyId(phoneKey.publicKey())
        val nonce = newNonce()

        val challenge = Messages.parseChallenge(exchange(Messages.hello(keyId, nonce)))
        // Check the car before asking the user, so a fake car cannot trigger a prompt.
        if (!Crypto.verify(carKey, Crypto.challengeMessage(keyId, nonce, challenge.carNonce), challenge.signature)) {
            throw ProtocolException("This is not the paired car")
        }

        val signature = authorize(phoneKey.newSignature(), action) ?: return@run "Cancelled"
        signature.update(Crypto.commandMessage(action, keyId, Crypto.keyId(carKey), nonce, challenge.carNonce))
        val command = Messages.command(action, Crypto.derToRaw(signature.sign()))

        val result = Messages.parseResult(exchange(command))
        _state.update { it.copy(locked = result.locked) }
        if (result.status != Status.OK) throw ProtocolException("Car: ${result.status.text}")
        lastCommand = command
        _state.update { it.copy(canReplay = true) }
        if (result.locked) "Locked" else "Unlocked"
    }

    /** Act as an attacker who recorded the last command and sends it again for a new challenge. */
    fun replayAttack() = run("Replaying the last command") {
        val recorded = lastCommand ?: throw ProtocolException("Nothing recorded yet")
        Messages.parseChallenge(exchange(Messages.hello(Crypto.keyId(phoneKey.publicKey()), newNonce())))
        val result = Messages.parseResult(exchange(recorded))
        _state.update { it.copy(locked = result.locked) }
        if (result.status == Status.OK) "REPLAY ACCEPTED: this is a bug" else "Replay rejected: ${result.status.text}"
    }

    override fun onCleared() = link.close()

    private fun run(startMessage: String, block: suspend () -> String) {
        if (_state.value.busy) return
        _state.update { it.copy(busy = true, message = startMessage) }
        viewModelScope.launch {
            val message = try {
                block()
            } catch (_: TimeoutCancellationException) {
                "The car did not answer in time"
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                e.message ?: e.javaClass.simpleName
            }
            _state.update { it.copy(busy = false, pairingCode = null, message = message) }
        }
    }

    private suspend fun exchange(frame: Frame): Frame {
        link.discardPending()
        send(frame)
        return receive(REPLY_TIMEOUT_MS)
    }

    private suspend fun send(frame: Frame) {
        link.send(frame)
        log("Phone to car", frame)
    }

    private suspend fun receive(timeoutMs: Long): Frame = link.receive(timeoutMs).also { log("Car to phone", it) }

    private fun log(direction: String, frame: Frame) {
        val entry = LogEntry(nextLogId++, "$direction: ${frame.type}", frame.describe())
        _state.update { it.copy(log = (listOf(entry) + it.log).take(MAX_LOG)) }
    }

    private fun newNonce() = ByteArray(Crypto.NONCE_SIZE).also(random::nextBytes)

    private fun carPublicKey(): ByteArray? = prefs.getString(CAR_KEY, null)?.let { Base64.decode(it, Base64.NO_WRAP) }

    private companion object {
        const val CAR_KEY = "car_public_key"
        const val REPLY_TIMEOUT_MS = 5_000L
        const val PAIRING_TIMEOUT_MS = 60_000L
        const val MAX_LOG = 50
    }
}
