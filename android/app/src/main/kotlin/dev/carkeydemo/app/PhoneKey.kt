package dev.carkeydemo.app

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import dev.carkeydemo.protocol.Crypto
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/** The phone's signing key. The private key never leaves Android Keystore. */
class PhoneKey(private val context: Context) {
    private val keyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

    val exists: Boolean get() = keyStore.containsAlias(ALIAS)

    fun publicKey(): ByteArray = Crypto.encodePublicKey(keyStore.getCertificate(ALIAS).publicKey)

    fun create() {
        val hasStrongBox = context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        try {
            generate(strongBox = hasStrongBox)
        } catch (_: StrongBoxUnavailableException) {
            generate(strongBox = false)
        }
    }

    fun delete() = keyStore.deleteEntry(ALIAS)

    /** A signature that only works after BiometricPrompt has approved it, and only once. */
    fun newSignature(): Signature =
        Signature.getInstance(Crypto.SIGNATURE_ALGORITHM).apply {
            initSign(keyStore.getKey(ALIAS, null) as PrivateKey)
        }

    private fun generate(strongBox: Boolean) {
        val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true)
            .setIsStrongBoxBacked(strongBox)
            .apply {
                // On Android 10 the default is already one strong biometric check per use.
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                }
            }
            .build()
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER).run {
            initialize(spec)
            generateKeyPair()
        }
    }

    private companion object {
        const val PROVIDER = "AndroidKeyStore"
        const val ALIAS = "car-key"
    }
}
