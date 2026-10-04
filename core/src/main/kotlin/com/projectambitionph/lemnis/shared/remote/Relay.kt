package com.projectambitionph.lemnis.shared.remote

import com.projectambitionph.lemnis.shared.net.pipe
import com.projectambitionph.lemnis.shared.pairing.PinnedTrustManager
import com.projectambitionph.lemnis.shared.pairing.RestrictedSocketFactory
import com.projectambitionph.lemnis.shared.pairing.fingerprint
import com.projectambitionph.lemnis.shared.pairing.isAllowedCipherSuite
import com.projectambitionph.lemnis.shared.pairing.isIpLiteral
import com.projectambitionph.lemnis.shared.pairing.pairedSslContext
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.IOException
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URLDecoder
import java.net.URLEncoder
import java.security.KeyFactory
import java.security.KeyPair
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.put

/*
 * The relay: for when no direct path reaches the PC, both sides
 * connect OUT to a relay that splices their bytes. Inside the splice runs the same mutual, pinned
 * TLS as at home, end to end, so the relay only ever carries ciphertext. This file is the whole
 * protocol: the relay server, the PC's side (register, accept sessions) and the phone's side
 * (dial). Specified here under Apache-2.0 like the pairing protocol, so anyone can run their own.
 *
 * Wire format before the splice: frames of [u16 big-endian length][UTF-8 JSON object], each with
 * a "t" (type). After both sides get "ok", the connection carries raw bytes only.
 */

const val RELAY_PROTOCOL_VERSION = 1
const val DEFAULT_RELAY_PORT = 47830
private const val MAX_FRAME_BYTES = 4096
private const val REGISTER_CONTEXT = "lemnis-relay-register-v1:"
private const val FIRST_FRAME_TIMEOUT_MS = 10_000
private const val CONTROL_TIMEOUT_MS = 90_000
const val RELAY_KEEPALIVE_MS = 25_000L

private val json = Json { ignoreUnknownKeys = true }
private val HEX_64 = Regex("[0-9a-f]{64}")
private val HEX_32 = Regex("[0-9a-f]{32}")
private val HOST_NAME = Regex("^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")

/**
 * Where a relay is and which key it must present: `lemnis-relay:v1?host=…&port=…&fp=…`. The outer
 * TLS to the relay pins [fingerprint], like everything else in Lemnis: no certificate authorities.
 */
data class RelayLink(val host: String, val port: Int, val fingerprint: String) {
    fun toUri(): String = "lemnis-relay:v$RELAY_PROTOCOL_VERSION?" + listOf("host" to host, "port" to port.toString(), "fp" to fingerprint)
        .joinToString("&") { (k, v) -> "$k=" + URLEncoder.encode(v, "UTF-8") }

    companion object {
        fun parse(uri: String): RelayLink? {
            val match = Regex("^lemnis-relay:v(\\d+)\\?(.*)$").matchEntire(uri.trim()) ?: return null
            if (match.groupValues[1].toIntOrNull() != RELAY_PROTOCOL_VERSION) return null
            val params = match.groupValues[2].split('&').mapNotNull { part ->
                val i = part.indexOf('=')
                if (i <= 0) null else part.substring(0, i) to URLDecoder.decode(part.substring(i + 1), "UTF-8")
            }.toMap()
            val host = params["host"]?.trim()?.lowercase()?.takeIf { isIpLiteral(it) || HOST_NAME.matches(it) } ?: return null
            val port = params["port"]?.toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
            val fp = params["fp"]?.lowercase()?.takeIf { HEX_64.matches(it) } ?: return null
            return RelayLink(host, port, fp)
        }
    }
}

/** A PC's rendezvous id at the relay: SHA-256 of its relay public key, so only that key can claim it. */
fun relayId(relayKey: KeyPair): String = fingerprint(relayKey.public)

/** What the PC signs to prove it holds the relay key: the context string and the relay's challenge. */
fun signRelayChallenge(relayKey: KeyPair, nonce: String): String =
    Base64.getEncoder().encodeToString(
        Signature.getInstance("SHA256withECDSA").run {
            initSign(relayKey.private)
            update((REGISTER_CONTEXT + nonce).toByteArray(Charsets.US_ASCII))
            sign()
        },
    )

/** The id a registration proves, or null when the signature doesn't check out. */
fun verifyRelayRegistration(publicKeyBase64: String, signatureBase64: String, nonce: String): String? = runCatching {
    val keyBytes = Base64.getDecoder().decode(publicKeyBase64)
    if (keyBytes.size > 512) return null
    val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(keyBytes))
    val ok = Signature.getInstance("SHA256withECDSA").run {
        initVerify(key)
        update((REGISTER_CONTEXT + nonce).toByteArray(Charsets.US_ASCII))
        verify(Base64.getDecoder().decode(signatureBase64))
    }
    if (ok) fingerprint(key) else null
}.getOrNull()

/** Reads one frame. Null at a clean end of stream. */
fun readFrame(input: DataInputStream): JsonObject? {
    val length = try {
        input.readUnsignedShort()
    } catch (_: EOFException) {
        return null
    }
    if (length == 0 || length > MAX_FRAME_BYTES) throw IOException("Bad relay frame.")
    val bytes = ByteArray(length).also(input::readFully)
    return json.parseToJsonElement(bytes.toString(Charsets.UTF_8)) as? JsonObject ?: throw IOException("Bad relay frame.")
}

fun writeFrame(output: DataOutputStream, frame: JsonObject) {
    val bytes = frame.toString().toByteArray(Charsets.UTF_8)
    require(bytes.size in 1..MAX_FRAME_BYTES)
    synchronized(output) {
        output.writeShort(bytes.size)
        output.write(bytes)
        output.flush()
    }
}

private fun frame(type: String, vararg fields: Pair<String, Any>): JsonObject = buildJsonObject {
    put("t", type)
    fields.forEach { (k, v) ->
        when (v) {
            is String -> put(k, v)
            is Int -> put(k, v)
            else -> put(k, v.toString())
        }
    }
}

private fun JsonObject.str(key: String): String? = (this[key] as? JsonPrimitive)?.contentOrNull
private val JsonObject.type: String? get() = str("t")

private fun randomHex(bytes: Int, random: SecureRandom): String =
    ByteArray(bytes).also(random::nextBytes).joinToString("") { "%02x".format(it) }

/** The outer TLS to a relay: no client certificate, the relay's key pinned from its link. */
fun relayClientContext(link: RelayLink): SSLContext = pairedSslContext(emptyArray(), PinnedTrustManager({ setOf(link.fingerprint) }))

private fun openRelay(link: RelayLink, ssl: SSLContext, timeoutMs: Int): SSLSocket {
    val plain = Socket()
    try {
        plain.connect(InetSocketAddress(link.host, link.port), timeoutMs)
        val socket = RestrictedSocketFactory(ssl.socketFactory).createSocket(plain, link.host, link.port, true) as SSLSocket
        socket.soTimeout = timeoutMs
        socket.startHandshake()
        return socket
    } catch (e: Exception) {
        runCatching { plain.close() }
        throw e
    }
}

/** Why a relay refused a connection; the phone shows it and falls back on-device. */
class RelayRefused(val reason: String) : IOException("Relay refused: $reason")

/**
 * The phone's side: connects to [link] and asks for the PC registered as [id]. Returns a socket
 * that carries raw bytes to that PC once it accepted, ready for the inner, pinned TLS.
 */
fun relayDial(link: RelayLink, id: String, timeoutMs: Int = 8_000, ssl: SSLContext = relayClientContext(link)): Socket {
    val socket = openRelay(link, ssl, timeoutMs)
    try {
        // The relay waits up to 30 s for the PC to accept.
        socket.soTimeout = maxOf(timeoutMs, 35_000)
        writeFrame(DataOutputStream(socket.outputStream), frame("connect", "v" to RELAY_PROTOCOL_VERSION, "id" to id))
        val reply = readFrame(DataInputStream(socket.inputStream)) ?: throw IOException("Relay closed the connection.")
        if (reply.type != "ok") throw RelayRefused(reply.str("reason") ?: "refused")
        socket.soTimeout = 0
        return socket
    } catch (e: Exception) {
        runCatching { socket.close() }
        throw e
    }
}

/**
 * A loopback door to a PC through a relay (the phone's side): every connection to
 * `127.0.0.1:[port]` is carried through the relay to the PC registered as [id]. The phone's
 * ordinary pinned HTTPS client then talks to the loopback port, so its TLS code doesn't change.
 * Only loopback is ever bound.
 */
class RelayForwarder(private val link: RelayLink, private val id: String, private val dialTimeoutMs: Int = 8_000) {
    private val server = ServerSocket(0, 8, java.net.InetAddress.getLoopbackAddress())
    val port: Int get() = server.localPort
    val key: Pair<RelayLink, String> get() = link to id
    @Volatile private var closed = false

    init {
        Thread({
            while (!closed) {
                val local = runCatching { server.accept() }.getOrNull() ?: break
                Thread({
                    val far = runCatching { relayDial(link, id, dialTimeoutMs) }.getOrNull()
                    if (far == null) runCatching { local.close() } else pipe(local, far, "relay-dial")
                }, "lemnis-relay-dial").apply { isDaemon = true; start() }
            }
        }, "lemnis-relay-forwarder").apply { isDaemon = true; start() }
    }

    fun close() {
        closed = true
        runCatching { server.close() }
    }
}

/** The PC's link to its relay, as the Devices screen shows it. */
sealed interface RelayHostState {
    data object Off : RelayHostState
    data object Connecting : RelayHostState
    data class Registered(val id: String) : RelayHostState
    data class Failed(val reason: String) : RelayHostState
}

/**
 * The PC's side: keeps one control connection to the relay, registered under [relayKey]'s id,
 * and for each phone that connects opens a fresh data connection and splices it to [openLocal]
 * (the remote listener on loopback). Reconnects with back-off until [stop].
 */
class RelayHost(
    private val link: RelayLink,
    private val relayKey: KeyPair,
    private val openLocal: () -> Socket,
    private val onState: (RelayHostState) -> Unit = {},
    private val onSession: () -> Unit = {},
    /** Runs when a spliced session ends, with the local socket [openLocal] gave. */
    private val onLocalClosed: (Socket) -> Unit = {},
) {
    private val ssl = relayClientContext(link)
    @Volatile private var running = true
    @Volatile private var control: SSLSocket? = null

    val id: String = relayId(relayKey)

    fun start(): RelayHost {
        Thread(::run, "lemnis-relay-host").apply { isDaemon = true; start() }
        return this
    }

    fun stop() {
        running = false
        runCatching { control?.close() }
        onState(RelayHostState.Off)
    }

    private fun run() {
        var backoffMs = 2_000L
        while (running) {
            onState(RelayHostState.Connecting)
            val reason = runCatching { session() }.exceptionOrNull()?.let { it.message ?: it.javaClass.simpleName }
            if (!running) break
            onState(RelayHostState.Failed(reason ?: "relay closed the connection"))
            Thread.sleep(backoffMs)
            backoffMs = (backoffMs * 2).coerceAtMost(60_000)
        }
    }

    /** One registered control connection, until it fails. */
    private fun session() {
        val socket = openRelay(link, ssl, 10_000)
        control = socket
        try {
            val input = DataInputStream(socket.inputStream)
            val output = DataOutputStream(socket.outputStream)
            writeFrame(output, frame("hello", "v" to RELAY_PROTOCOL_VERSION, "role" to "host"))
            val challenge = readFrame(input)?.takeIf { it.type == "challenge" }?.str("nonce") ?: throw IOException("relay sent no challenge")
            writeFrame(
                output,
                frame(
                    "register",
                    "key" to Base64.getEncoder().encodeToString(relayKey.public.encoded),
                    "sig" to signRelayChallenge(relayKey, challenge),
                ),
            )
            val reply = readFrame(input) ?: throw IOException("relay closed the connection")
            if (reply.type != "ok" || reply.str("id") != id) throw IOException(reply.str("reason") ?: "registration refused")
            onState(RelayHostState.Registered(id))
            socket.soTimeout = CONTROL_TIMEOUT_MS
            val keepalive = Thread({
                while (running && !socket.isClosed) {
                    runCatching { Thread.sleep(RELAY_KEEPALIVE_MS); writeFrame(output, frame("ping")) }.onFailure { runCatching { socket.close() } }
                }
            }, "lemnis-relay-keepalive").apply { isDaemon = true; start() }
            try {
                while (running) {
                    val f = readFrame(input) ?: throw IOException("relay closed the connection")
                    when (f.type) {
                        "incoming" -> f.str("session")?.takeIf { HEX_32.matches(it) }?.let(::accept)
                        "pong" -> Unit
                    }
                }
            } finally {
                keepalive.interrupt()
            }
        } finally {
            runCatching { socket.close() }
            control = null
        }
    }

    private fun accept(session: String) = Thread({
        runCatching {
            val data = openRelay(link, ssl, 10_000)
            try {
                writeFrame(DataOutputStream(data.outputStream), frame("accept", "v" to RELAY_PROTOCOL_VERSION, "session" to session))
                val reply = readFrame(DataInputStream(data.inputStream))
                if (reply?.type != "ok") throw IOException("session refused")
                data.soTimeout = 0
                val local = openLocal()
                onSession()
                pipe(local, data, "relay-host") { onLocalClosed(local) }
            } catch (e: Exception) {
                runCatching { data.close() }
                throw e
            }
        }
    }, "lemnis-relay-accept").apply { isDaemon = true; start() }
}

/** The relay's limits. Defaults suit a self-hosted relay; a shared one can set a quota. */
data class RelayLimits(
    val sessionsPerId: Int = 4,
    val acceptTimeoutMs: Long = 30_000,
    val idleMs: Long = 120_000,
    val connectionsPerIp: Int = 16,
    val newConnectionsPerIpPerMinute: Int = 60,
    /** Bytes per id per calendar month (counted since the relay started); null for no cap. */
    val monthlyBytesPerId: Long? = null,
)

/**
 * The relay server. Forwards bytes between a phone and the PC it asked for, after the PC
 * proved it holds the key the id names. It never sees inside the end-to-end TLS, stores nothing
 * but counters, and logs no addresses or ids (only what [log] is given: counts and reasons).
 */
class RelayServer(
    private val ssl: SSLContext,
    private val limits: RelayLimits = RelayLimits(),
    private val clock: () -> Long = System::currentTimeMillis,
    private val log: (String) -> Unit = {},
) {
    private class Host(val socket: Socket, val output: DataOutputStream) {
        val sessions = AtomicInteger(0)
    }

    /** A phone waiting for its PC. [done] opens when the splice ends, so both handler threads (and their per-address slots) last as long as it. */
    private class Pending(val id: String, val host: Host, val future: CompletableFuture<Socket>) {
        val done = CountDownLatch(1)
    }

    private class Active(val id: String, val sockets: List<Socket>) {
        val lastTraffic = AtomicLong(0)
    }

    private val random = SecureRandom()
    private val hosts = ConcurrentHashMap<String, Host>()
    private val pending = ConcurrentHashMap<String, Pending>()
    private val active = ConcurrentHashMap.newKeySet<Active>()
    private val perIp = ConcurrentHashMap<String, AtomicInteger>()
    private val recentByIp = ConcurrentHashMap<String, ArrayDeque<Long>>()
    private val usage = ConcurrentHashMap<String, AtomicLong>()
    @Volatile private var usageMonth = month()
    private var server: SSLServerSocket? = null
    @Volatile private var running = false

    /** Registered PCs and open sessions now: what an operator may see. */
    val registeredCount: Int get() = hosts.size
    val activeSessions: Int get() = active.size

    @Synchronized
    fun start(port: Int, bindAddress: String = "0.0.0.0"): Int {
        server?.let { return it.localPort }
        val s = ssl.serverSocketFactory.createServerSocket() as SSLServerSocket
        s.reuseAddress = true
        s.bind(InetSocketAddress(bindAddress, port), 64)
        s.needClientAuth = false
        s.enabledProtocols = s.supportedProtocols.filter { it == "TLSv1.3" || it == "TLSv1.2" }.toTypedArray()
        s.enabledCipherSuites = s.supportedCipherSuites.filter(::isAllowedCipherSuite).toTypedArray()
        server = s
        running = true
        Thread({ acceptLoop(s) }, "lemnis-relay-accept").apply { isDaemon = true; start() }
        Thread(::sweep, "lemnis-relay-sweep").apply { isDaemon = true; start() }
        return s.localPort
    }

    @Synchronized
    fun stop() {
        running = false
        runCatching { server?.close() }
        server = null
        hosts.values.forEach { runCatching { it.socket.close() } }
        active.forEach { a -> a.sockets.forEach { runCatching { it.close() } } }
        hosts.clear()
        active.clear()
    }

    private fun acceptLoop(s: SSLServerSocket) {
        while (running) {
            val socket = runCatching { s.accept() }.getOrNull() ?: break
            val ip = socket.inetAddress.hostAddress
            if (!admit(ip)) {
                runCatching { socket.close() }
                continue
            }
            Thread({
                try {
                    handle(socket as SSLSocket)
                } catch (_: Exception) {
                    runCatching { socket.close() }
                } finally {
                    perIp[ip]?.decrementAndGet()
                }
            }, "lemnis-relay-conn").apply { isDaemon = true; start() }
        }
    }

    /** Per-address caps: open connections, and new ones a minute. */
    private fun admit(ip: String): Boolean {
        val now = clock()
        val recent = recentByIp.getOrPut(ip) { ArrayDeque() }
        synchronized(recent) {
            while (recent.isNotEmpty() && now - recent.first() > 60_000) recent.removeFirst()
            if (recent.size >= limits.newConnectionsPerIpPerMinute) return false
            recent.addLast(now)
        }
        val open = perIp.getOrPut(ip) { AtomicInteger(0) }
        if (open.incrementAndGet() > limits.connectionsPerIp) {
            open.decrementAndGet()
            return false
        }
        return true
    }

    private fun handle(socket: SSLSocket) {
        socket.soTimeout = FIRST_FRAME_TIMEOUT_MS
        socket.startHandshake()
        val input = DataInputStream(socket.inputStream)
        val output = DataOutputStream(socket.outputStream)
        val first = readFrame(input) ?: return socket.close()
        if ((first["v"] as? JsonPrimitive)?.intOrNull != RELAY_PROTOCOL_VERSION) return refuse(socket, output, "version")
        when (first.type) {
            "hello" -> host(socket, input, output)
            "connect" -> connect(socket, output, first.str("id"))
            "accept" -> accept(socket, output, first.str("session"))
            else -> refuse(socket, output, "bad request")
        }
    }

    private fun refuse(socket: Socket, output: DataOutputStream, reason: String) {
        runCatching { writeFrame(output, frame("error", "reason" to reason)) }
        runCatching { socket.close() }
    }

    private fun host(socket: SSLSocket, input: DataInputStream, output: DataOutputStream) {
        val nonce = randomHex(32, random)
        writeFrame(output, frame("challenge", "nonce" to nonce))
        val register = readFrame(input)?.takeIf { it.type == "register" } ?: return refuse(socket, output, "bad request")
        val id = verifyRelayRegistration(register.str("key").orEmpty(), register.str("sig").orEmpty(), nonce)
            ?: return refuse(socket, output, "bad signature")
        val host = Host(socket, output)
        // A PC that reconnects (restart, new address) replaces its old registration.
        hosts.put(id, host)?.let { old -> runCatching { old.socket.close() } }
        writeFrame(output, frame("ok", "id" to id))
        log("host registered (${hosts.size} registered)")
        socket.soTimeout = CONTROL_TIMEOUT_MS
        try {
            while (running) {
                val f = readFrame(input) ?: break
                if (f.type == "ping") writeFrame(output, frame("pong"))
            }
        } catch (_: IOException) {
            // Dropped or timed out: the PC reconnects.
        } finally {
            hosts.remove(id, host)
            runCatching { socket.close() }
        }
    }

    private fun connect(socket: SSLSocket, output: DataOutputStream, id: String?) {
        if (id == null || !HEX_64.matches(id)) return refuse(socket, output, "bad request")
        val host = hosts[id] ?: return refuse(socket, output, "offline")
        if (overQuota(id)) return refuse(socket, output, "quota")
        if (host.sessions.incrementAndGet() > limits.sessionsPerId) {
            host.sessions.decrementAndGet()
            return refuse(socket, output, "busy")
        }
        val session = randomHex(16, random)
        val p = Pending(id, host, CompletableFuture<Socket>())
        var spliced = false
        try {
            pending[session] = p
            try {
                writeFrame(host.output, frame("incoming", "session" to session))
            } catch (_: IOException) {
                pending.remove(session)
                return refuse(socket, output, "offline")
            }
            val far = try {
                p.future.get(limits.acceptTimeoutMs, TimeUnit.MILLISECONDS)
            } catch (_: Exception) {
                pending.remove(session)
                return refuse(socket, output, "timeout")
            }
            writeFrame(output, frame("ok"))
            writeFrame(DataOutputStream(far.outputStream), frame("ok"))
            socket.soTimeout = 0
            far.soTimeout = 0
            val a = Active(id, listOf(socket, far)).also { it.lastTraffic.set(clock()) }
            active += a
            spliced = true
            val counter = usage.getOrPut(id) { AtomicLong(0) }
            pipe(socket, far, "relay", onTraffic = { n -> a.lastTraffic.set(clock()); counter.addAndGet(n.toLong()) }) {
                active -= a
                host.sessions.decrementAndGet()
                p.done.countDown()
            }
            p.done.await()
        } finally {
            if (!spliced) {
                host.sessions.decrementAndGet()
                p.done.countDown()
            }
        }
    }

    private fun accept(socket: SSLSocket, output: DataOutputStream, session: String?) {
        val p = session?.takeIf { HEX_32.matches(it) }?.let { pending.remove(it) } ?: return refuse(socket, output, "no such session")
        // Only the registered PC's own connection could have learnt the session; it arrives on a fresh socket.
        if (hosts[p.id] !== p.host) {
            p.future.completeExceptionally(IOException("host gone"))
            return refuse(socket, output, "no such session")
        }
        p.future.complete(socket)
        p.done.await()
    }

    private fun overQuota(id: String): Boolean {
        val cap = limits.monthlyBytesPerId ?: return false
        val m = month()
        if (m != usageMonth) {
            usage.clear()
            usageMonth = m
        }
        return (usage[id]?.get() ?: 0) >= cap
    }

    private fun month(): Int {
        val c = java.util.Calendar.getInstance(java.util.TimeZone.getTimeZone("UTC")).apply { timeInMillis = clock() }
        return c.get(java.util.Calendar.YEAR) * 12 + c.get(java.util.Calendar.MONTH)
    }

    /** Closes sessions idle too long, and forgets pending ones nobody accepted. */
    private fun sweep() {
        while (running) {
            runCatching { Thread.sleep(5_000) }
            val now = clock()
            active.filter { now - it.lastTraffic.get() > limits.idleMs }.forEach { a ->
                a.sockets.forEach { runCatching { it.close() } }
                active -= a
            }
        }
    }
}

/** A relay server's TLS: presents its own key; no client certificates asked for. */
fun relayServerContext(keyManagers: Array<javax.net.ssl.KeyManager>): SSLContext =
    SSLContext.getInstance("TLS").apply { init(keyManagers, null, null) }
