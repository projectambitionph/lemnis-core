package com.projectambitionph.lemnis.shared.pairing

import java.io.IOException
import java.net.InetAddress
import java.net.Socket
import java.net.URI
import java.security.Principal
import java.security.PrivateKey
import java.security.cert.X509Certificate
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.KeyManager
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.X509ExtendedKeyManager

/*
 * TLS between paired devices (§4.2): TLS 1.3 where the platform has it, 1.2 at least, forward-
 * secret AEAD ciphers only, and both sides authenticated by pinned keys instead of certificate
 * authorities and host names.
 */

private val ALLOWED_PROTOCOLS = listOf("TLSv1.3", "TLSv1.2")

/** TLS 1.3 suites, and TLS 1.2 ECDHE suites with AES-GCM or ChaCha20-Poly1305. Nothing else. */
fun isAllowedCipherSuite(suite: String): Boolean =
    suite.startsWith("TLS_AES_") || suite.startsWith("TLS_CHACHA20_") ||
        (suite.startsWith("TLS_ECDHE_") && (suite.contains("_GCM_") || suite.contains("CHACHA20_POLY1305")))

/** Applies [ALLOWED_PROTOCOLS] and [isAllowedCipherSuite] to a socket. Throws if nothing acceptable remains. */
fun restrict(socket: SSLSocket): SSLSocket = socket.apply {
    enabledProtocols = supportedProtocols.filter { it in ALLOWED_PROTOCOLS }.toTypedArray()
        .also { if (it.isEmpty()) throw IOException("This device has no TLS 1.2 or 1.3.") }
    enabledCipherSuites = supportedCipherSuites.filter(::isAllowedCipherSuite).toTypedArray()
        .also { if (it.isEmpty()) throw IOException("No acceptable TLS cipher suite.") }
}

/** An [SSLSocketFactory] whose every socket is [restrict]ed. */
class RestrictedSocketFactory(private val base: SSLSocketFactory) : SSLSocketFactory() {
    override fun getDefaultCipherSuites(): Array<String> = base.defaultCipherSuites.filter(::isAllowedCipherSuite).toTypedArray()
    override fun getSupportedCipherSuites(): Array<String> = base.supportedCipherSuites.filter(::isAllowedCipherSuite).toTypedArray()
    override fun createSocket(s: Socket?, host: String?, port: Int, autoClose: Boolean): Socket = restrict(base.createSocket(s, host, port, autoClose) as SSLSocket)
    override fun createSocket(host: String?, port: Int): Socket = restrict(base.createSocket(host, port) as SSLSocket)
    override fun createSocket(host: String?, port: Int, localHost: InetAddress?, localPort: Int): Socket =
        restrict(base.createSocket(host, port, localHost, localPort) as SSLSocket)
    override fun createSocket(host: InetAddress?, port: Int): Socket = restrict(base.createSocket(host, port) as SSLSocket)
    override fun createSocket(address: InetAddress?, port: Int, localAddress: InetAddress?, localPort: Int): Socket =
        restrict(base.createSocket(address, port, localAddress, localPort) as SSLSocket)
}

/**
 * Presents exactly one identity, [key] + [certificate], whatever the peer asks for. Works with
 * keys that can't leave their store (Windows certificate store, Android Keystore), and never
 * offers some other certificate that happens to sit in the same store.
 */
class SingleIdentityKeyManager(private val key: PrivateKey, private val certificate: X509Certificate) : X509ExtendedKeyManager() {
    private val alias = "lemnis-device"
    override fun getClientAliases(keyType: String?, issuers: Array<out Principal>?) = arrayOf(alias)
    override fun chooseClientAlias(keyType: Array<out String>?, issuers: Array<out Principal>?, socket: Socket?) = alias
    override fun chooseEngineClientAlias(keyType: Array<out String>?, issuers: Array<out Principal>?, engine: SSLEngine?) = alias
    override fun getServerAliases(keyType: String?, issuers: Array<out Principal>?) = arrayOf(alias)
    override fun chooseServerAlias(keyType: String?, issuers: Array<out Principal>?, socket: Socket?) = alias
    override fun chooseEngineServerAlias(keyType: String?, issuers: Array<out Principal>?, engine: SSLEngine?) = alias
    override fun getCertificateChain(alias: String?): Array<X509Certificate> = arrayOf(certificate)
    override fun getPrivateKey(alias: String?): PrivateKey = key
}

/** Key managers presenting [key] + [certificate] as this device's identity. */
fun identityKeyManagers(key: PrivateKey, certificate: X509Certificate): Array<KeyManager> =
    arrayOf(SingleIdentityKeyManager(key, certificate))

/** An SSL context that presents [keyManagers] and trusts only what [trust] pins. */
fun pairedSslContext(keyManagers: Array<KeyManager>, trust: PinnedTrustManager): SSLContext =
    SSLContext.getInstance("TLS").apply { init(keyManagers, arrayOf(trust), null) }

/** The key is the identity, not the address: addresses on a LAN change, so host names aren't checked. */
private val PIN_IS_IDENTITY = HostnameVerifier { _, _ -> true }

private fun open(url: String, ssl: SSLContext, connectTimeoutMs: Int, readTimeoutMs: Int): HttpsURLConnection {
    val connection = URI(url).toURL().openConnection() as HttpsURLConnection
    connection.sslSocketFactory = RestrictedSocketFactory(ssl.socketFactory)
    connection.hostnameVerifier = PIN_IS_IDENTITY
    connection.connectTimeout = connectTimeoutMs
    connection.readTimeout = readTimeoutMs
    connection.useCaches = false
    return connection
}

/** `https://host:port` for a paired device's address (IPv6 literals in brackets). */
fun gatewayOrigin(address: String, port: Int): String = if (address.contains(':')) "https://[$address]:$port" else "https://$address:$port"

/** A streamed reply: the HTTP [status], its [lines] as they arrive, or [errorBody]. [close] drops the connection. */
class PairedResponse(val status: Int, val lines: Sequence<String>, val errorBody: String, val close: () -> Unit)

/** The phone's connection to its paired PC. No API key is sent: the TLS client certificate is the credential. */
class PairedTransport(private val ssl: () -> SSLContext) {
    fun open(url: String, body: String): PairedResponse {
        // The PC sends a keepalive every 10 s while its model is quiet (§6a), so 45 s of silence is a
        // dead connection, and the reply resumes instead of waiting minutes.
        val connection = open(url, ssl(), connectTimeoutMs = 5_000, readTimeoutMs = 45_000)
        connection.requestMethod = "POST"
        connection.doOutput = true
        connection.setRequestProperty("Content-Type", "application/json")
        connection.setRequestProperty("Accept", "text/event-stream")
        try {
            connection.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
            val status = connection.responseCode
            val close = { runCatching { connection.disconnect() }; Unit }
            return if (status in 200..299) {
                val reader = connection.inputStream.bufferedReader(Charsets.UTF_8)
                PairedResponse(status, generateSequence { reader.readLine() }, "", close)
            } else {
                val error = connection.errorStream?.bufferedReader()?.use { it.readText() }.orEmpty()
                PairedResponse(status, emptySequence(), error, close)
            }
        } catch (e: Exception) {
            connection.disconnect()
            throw e
        }
    }
}

/**
 * Asks a paired PC what it's running (§9: short timeout; an unreachable PC is just null).
 * [headers] carry what the phone reports about itself, e.g. its screen lock.
 */
fun fetchStatus(origin: String, ssl: SSLContext, timeoutMs: Int = 1_500, headers: Map<String, String> = emptyMap()): GatewayStatus? = runCatching {
    val connection = open(origin + PATH_STATUS, ssl, timeoutMs, timeoutMs)
    headers.forEach { (k, v) -> connection.setRequestProperty(k, v) }
    try {
        if (connection.responseCode != 200) null else GatewayStatus.parse(connection.inputStream.bufferedReader().readText())
    } finally {
        connection.disconnect()
    }
}.getOrNull()

/**
 * Sends a pairing request and waits for the user to approve or decline on the PC (up to
 * [waitMs]). [ssl] must pin the fingerprint from the QR code. Null when the PC can't be reached
 * or answers with something unexpected.
 */
fun requestPairing(origin: String, ssl: SSLContext, request: PairRequest, waitMs: Int = 120_000): PairResponse? = runCatching {
    val connection = open(origin + PATH_PAIR, ssl, connectTimeoutMs = 5_000, readTimeoutMs = waitMs)
    try {
        connection.requestMethod = "POST"
        connection.doOutput = true
        connection.setRequestProperty("Content-Type", "application/json")
        connection.outputStream.use { it.write(request.toJson().toByteArray(Charsets.UTF_8)) }
        val stream = if (connection.responseCode in 200..299) connection.inputStream else connection.errorStream
        stream?.bufferedReader()?.use { it.readText() }?.let(PairResponse::parse)
    } finally {
        connection.disconnect()
    }
}.getOrNull()

/**
 * POSTs JSON to a paired device and returns (status, body), or null when it can't be reached.
 * The same pinned TLS as everything else between paired devices.
 */
fun postPaired(url: String, ssl: SSLContext, body: String, timeoutMs: Int = 30_000): Pair<Int, String>? = runCatching {
    val connection = open(url, ssl, connectTimeoutMs = 5_000, readTimeoutMs = timeoutMs)
    try {
        connection.requestMethod = "POST"
        connection.doOutput = true
        connection.setRequestProperty("Content-Type", "application/json")
        connection.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
        val status = connection.responseCode
        val stream = if (status in 200..299) connection.inputStream else connection.errorStream
        status to (stream?.bufferedReader()?.use { it.readText() }.orEmpty())
    } finally {
        connection.disconnect()
    }
}.getOrNull()
