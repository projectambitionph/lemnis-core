package com.projectambitionph.lemnis.shared.pairing

import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.KeyPair
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import javax.net.ssl.X509TrustManager

/*
 * Device identity for pairing (docs/pairing-protocol.md §4): every install makes its own key pair,
 * and a device IS its public key. Nothing here trusts a certificate authority, a host name or a
 * server; trust is exactly "this key is in my paired list".
 */

/** A device's identity: lowercase hex SHA-256 of its public key's DER encoding. */
fun fingerprint(publicKey: PublicKey): String = sha256Hex(publicKey.encoded)

fun fingerprint(certificate: X509Certificate): String = fingerprint(certificate.publicKey)

/** The first 8 bytes of a fingerprint: what a desktop advertises over mDNS, useless without pairing. */
fun advertisedId(fingerprint: String): String = fingerprint.take(16)

/**
 * The 6-digit code both screens show during pairing: the first 4 bytes of
 * SHA-256(desktop fingerprint ‖ phone fingerprint), mod 1,000,000. Matching codes mean both devices
 * see the same two keys, so nothing sits in between.
 */
fun checkCode(desktopFingerprint: String, phoneFingerprint: String): String {
    val digest = MessageDigest.getInstance("SHA-256").digest((desktopFingerprint + phoneFingerprint).toByteArray(Charsets.US_ASCII))
    val value = ((digest[0].toLong() and 0xFF) shl 24) or ((digest[1].toLong() and 0xFF) shl 16) or
        ((digest[2].toLong() and 0xFF) shl 8) or (digest[3].toLong() and 0xFF)
    return (value % 1_000_000).toString().padStart(6, '0')
}

/** A fresh one-time pairing code: 128 random bits as hex. */
fun newPairingCode(random: SecureRandom = SecureRandom()): String =
    ByteArray(16).also(random::nextBytes).joinToString("") { "%02x".format(it) }

/** Compares secrets in time independent of where they differ. */
fun sameSecret(a: String, b: String): Boolean = MessageDigest.isEqual(a.toByteArray(), b.toByteArray())

private fun sha256Hex(bytes: ByteArray): String =
    MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

/**
 * Accepts a peer only if its certificate's key is pinned: in [pinned], or anything while
 * [acceptUnknown] is true (only during an open pairing window, where the code and the user's
 * approval do the authenticating). The same class serves both directions (client and server).
 */
class PinnedTrustManager(
    private val pinned: () -> Set<String>,
    private val acceptUnknown: () -> Boolean = { false },
) : X509TrustManager {

    fun isTrusted(chain: Array<out X509Certificate>?): Boolean {
        val leaf = chain?.firstOrNull() ?: return false
        return fingerprint(leaf) in pinned() || acceptUnknown()
    }

    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
        if (!isTrusted(chain)) throw CertificateException("Not a paired device.")
    }

    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
        if (!isTrusted(chain)) throw CertificateException("Not a paired device.")
    }

    override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
}

/**
 * A self-signed X.509 v3 certificate for [keyPair], since TLS carries keys in certificates. Only
 * the key matters (peers pin it); the name and dates are filler. Written out in DER here because
 * neither the JDK nor Android has a public certificate builder. [signer] defaults to the pair's
 * own private key; pass one (e.g. an Android Keystore key) when the key can't leave its store.
 */
fun selfSignedCertificate(
    keyPair: KeyPair,
    commonName: String,
    now: Date = Date(),
    signer: PrivateKey = keyPair.private,
): X509Certificate {
    val (signatureAlgorithm, algorithmId) = when (keyPair.public.algorithm) {
        "EC" -> "SHA256withECDSA" to der(0x30, oid("1.2.840.10045.4.3.2"))
        "RSA" -> "SHA256withRSA" to der(0x30, oid("1.2.840.113549.1.1.11") + byteArrayOf(0x05, 0x00))
        else -> throw IllegalArgumentException("Unsupported key type ${keyPair.public.algorithm}")
    }
    val name = der(0x30, der(0x31, der(0x30, oid("2.5.4.3") + der(0x0C, commonName.toByteArray(Charsets.UTF_8)))))
    val day = 24L * 60 * 60 * 1000
    val validity = der(0x30, utcTime(Date(now.time - day)) + utcTime(Date(now.time + 3650 * day)))
    val serial = BigInteger(1, ByteArray(16).also(SecureRandom()::nextBytes)).setBit(126)
    val tbs = der(
        0x30,
        der(0xA0, der(0x02, BigInteger.valueOf(2).toByteArray())) +
            der(0x02, serial.toByteArray()) +
            algorithmId + name + validity + name +
            keyPair.public.encoded,
    )
    val signature = Signature.getInstance(signatureAlgorithm).run {
        initSign(signer)
        update(tbs)
        sign()
    }
    val certificate = der(0x30, tbs + algorithmId + der(0x03, byteArrayOf(0) + signature))
    return CertificateFactory.getInstance("X.509").generateCertificate(certificate.inputStream()) as X509Certificate
}

private fun der(tag: Int, content: ByteArray): ByteArray {
    val out = ByteArrayOutputStream()
    out.write(tag)
    val n = content.size
    when {
        n < 0x80 -> out.write(n)
        n < 0x100 -> { out.write(0x81); out.write(n) }
        n < 0x10000 -> { out.write(0x82); out.write(n shr 8); out.write(n and 0xFF) }
        else -> { out.write(0x83); out.write(n shr 16); out.write((n shr 8) and 0xFF); out.write(n and 0xFF) }
    }
    out.write(content)
    return out.toByteArray()
}

private fun oid(dotted: String): ByteArray {
    val parts = dotted.split('.').map { it.toLong() }
    val body = ByteArrayOutputStream()
    body.write((parts[0] * 40 + parts[1]).toInt())
    for (value in parts.drop(2)) {
        val stack = ArrayDeque<Int>()
        var v = value
        stack.addFirst((v and 0x7F).toInt())
        v = v shr 7
        while (v > 0) {
            stack.addFirst(((v and 0x7F) or 0x80).toInt())
            v = v shr 7
        }
        stack.forEach(body::write)
    }
    return der(0x06, body.toByteArray())
}

private fun utcTime(date: Date): ByteArray {
    val format = SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US).apply { timeZone = TimeZone.getTimeZone("UTC") }
    return der(0x17, format.format(date).toByteArray(Charsets.US_ASCII))
}
