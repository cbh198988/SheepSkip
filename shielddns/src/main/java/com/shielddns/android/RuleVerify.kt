package com.shielddns.android

import java.security.KeyFactory
import java.security.PublicKey
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

object RuleVerify {

    private const val PUBLIC_KEY_B64 =
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEiBdpWOSMVQPh+L+2NRHPG+YPNyhklzcDTe5nrB5HxAQN" +
            "4pE8fkXbxEO26qc+wECtzJTq/cBpB9EWXYvGDX/0IA=="

    private const val ALGORITHM = "SHA256withECDSA"

    @Volatile
    private var cached: PublicKey? = null

    private fun publicKey(): PublicKey? {
        cached?.let { return it }
        val key = runCatching {
            val bytes = Base64.getDecoder().decode(PUBLIC_KEY_B64)
            KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(bytes))
        }.getOrNull()
        cached = key
        return key
    }

    fun verify(text: ByteArray, signature: ByteArray): Boolean {
        if (text.isEmpty() || signature.isEmpty()) return false
        val key = publicKey() ?: return false
        return runCatching {
            Signature.getInstance(ALGORITHM).run {
                initVerify(key)
                update(text)
                verify(signature)
            }
        }.getOrDefault(false)
    }
}
