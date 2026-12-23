package dev.carkeydemo.app

import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothSocket
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.os.ParcelUuid
import dev.carkeydemo.protocol.Frame
import dev.carkeydemo.protocol.FrameReader
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import java.io.IOException
import java.util.UUID
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * Bluetooth LE transport: scan, read the PSM over GATT, then exchange frames on an L2CAP channel.
 *
 * The caller must hold the Bluetooth permissions before calling [connect].
 */
@SuppressLint("MissingPermission")
class CarLink(
    private val context: Context,
    private val scope: CoroutineScope,
    private val onClosed: () -> Unit,
) {
    private var gatt: BluetoothGatt? = null
    private var socket: BluetoothSocket? = null
    private var incoming = Channel<Frame>(Channel.UNLIMITED)

    suspend fun connect() {
        try {
            val device = withTimeout(SCAN_TIMEOUT_MS) { scan() }
            val psm = withTimeout(GATT_TIMEOUT_MS) { readPsm(device) }
            // Bluetooth pairing is not used; the application protocol authenticates both sides.
            val newSocket = device.createInsecureL2capChannel(psm)
            socket = newSocket
            withContext(Dispatchers.IO) { newSocket.connect() }
            incoming = Channel(Channel.UNLIMITED)
            scope.launch(Dispatchers.IO) { readLoop(newSocket, incoming) }
        } catch (e: Exception) {
            close()
            throw e
        }
    }

    suspend fun send(frame: Frame) = withContext(Dispatchers.IO) {
        val out = socket?.outputStream ?: throw IOException("Not connected")
        // One write per frame, because the car expects one frame per SDU.
        out.write(frame.encode())
        out.flush()
    }

    suspend fun receive(timeoutMs: Long): Frame = withTimeout(timeoutMs) { incoming.receive() }

    /** Drop replies left over from an exchange that was abandoned. */
    fun discardPending() {
        while (incoming.tryReceive().isSuccess) Unit
    }

    fun close() {
        runCatching { socket?.close() }
        socket = null
        gatt?.disconnect()
        gatt?.close()
        gatt = null
    }

    private suspend fun readLoop(source: BluetoothSocket, target: Channel<Frame>) {
        val reader = FrameReader()
        val buffer = ByteArray(1024)
        var cause: Exception = IOException("Connection closed")
        try {
            while (true) {
                val count = source.inputStream.read(buffer)
                if (count < 0) break
                reader.push(buffer.copyOf(count)).forEach { target.send(it) }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            cause = e
        } finally {
            target.close(cause)
        }
        withContext(Dispatchers.Main) {
            // Ignore the end of a socket that has already been replaced.
            if (socket === source || socket == null) {
                close()
                onClosed()
            }
        }
    }

    private suspend fun scan(): BluetoothDevice = suspendCancellableCoroutine { continuation ->
        val adapter = context.getSystemService(BluetoothManager::class.java).adapter
        val scanner = adapter?.takeIf { it.isEnabled }?.bluetoothLeScanner
        if (scanner == null) {
            continuation.resumeWithException(IOException("Bluetooth is off"))
            return@suspendCancellableCoroutine
        }
        val callback = object : ScanCallback() {
            override fun onScanResult(callbackType: Int, result: ScanResult) {
                if (continuation.isActive) {
                    scanner.stopScan(this)
                    continuation.resume(result.device)
                }
            }

            override fun onScanFailed(errorCode: Int) {
                if (continuation.isActive) {
                    continuation.resumeWithException(IOException("Scan failed: $errorCode"))
                }
            }
        }
        continuation.invokeOnCancellation { runCatching { scanner.stopScan(callback) } }
        scanner.startScan(
            listOf(ScanFilter.Builder().setServiceUuid(ParcelUuid(SERVICE_UUID)).build()),
            ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build(),
            callback,
        )
    }

    /** The GATT connection stays open, because closing it could drop the link under the channel. */
    private suspend fun readPsm(device: BluetoothDevice): Int {
        val psm = CompletableDeferred<Int>()

        fun fail(message: String) {
            psm.completeExceptionally(IOException(message))
        }

        val callback = object : BluetoothGattCallback() {
            override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) {
                if (newState == BluetoothProfile.STATE_CONNECTED && status == BluetoothGatt.GATT_SUCCESS) {
                    if (!gatt.discoverServices()) fail("Could not start service discovery")
                } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                    fail("Connection failed: $status")
                }
            }

            override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) {
                val characteristic = gatt.getService(SERVICE_UUID)?.getCharacteristic(PSM_UUID)
                if (characteristic == null || !gatt.readCharacteristic(characteristic)) {
                    fail("Car service not found")
                }
            }

            override fun onCharacteristicRead(
                gatt: BluetoothGatt,
                characteristic: BluetoothGattCharacteristic,
                value: ByteArray,
                status: Int,
            ) = onPsm(value, status)

            @Deprecated("Called on Android 12 and earlier")
            @Suppress("DEPRECATION")
            override fun onCharacteristicRead(
                gatt: BluetoothGatt,
                characteristic: BluetoothGattCharacteristic,
                status: Int,
            ) = onPsm(characteristic.value ?: ByteArray(0), status)

            private fun onPsm(value: ByteArray, status: Int) {
                if (status == BluetoothGatt.GATT_SUCCESS && value.size == 2) {
                    psm.complete((value[0].toInt() and 0xFF) or (value[1].toInt() and 0xFF shl 8))
                } else {
                    fail("Could not read the PSM: $status")
                }
            }
        }
        gatt = device.connectGatt(context, false, callback, BluetoothDevice.TRANSPORT_LE)
        return psm.await()
    }

    private companion object {
        val SERVICE_UUID: UUID = UUID.fromString("7a1c0001-5b7e-4c0a-9d53-2f6e8b9a4c10")
        val PSM_UUID: UUID = UUID.fromString("7a1c0002-5b7e-4c0a-9d53-2f6e8b9a4c10")
        const val SCAN_TIMEOUT_MS = 15_000L
        const val GATT_TIMEOUT_MS = 15_000L
    }
}
