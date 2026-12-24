package com.projectambitionph.lemnis.relay

import com.projectambitionph.lemnis.shared.pairing.fingerprint
import com.projectambitionph.lemnis.shared.pairing.identityKeyManagers
import com.projectambitionph.lemnis.shared.pairing.selfSignedCertificate
import com.projectambitionph.lemnis.shared.remote.DEFAULT_RELAY_PORT
import com.projectambitionph.lemnis.shared.remote.RelayLimits
import com.projectambitionph.lemnis.shared.remote.RelayLink
import com.projectambitionph.lemnis.shared.remote.RelayServer
import com.projectambitionph.lemnis.shared.remote.relayServerContext
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import kotlin.io.path.exists
import kotlin.io.path.inputStream
import kotlin.io.path.outputStream

private const val USAGE = """lemnis relay: passes encrypted bytes between a phone and the PC it's paired with.

usage: relay --host <public name or IP> [--port 47830] [--data ./relay-data] [--quota-gb N]

  --host      the name or address phones and PCs use to reach this machine (goes in the relay link)
  --port      TCP port to listen on (default 47830; open it in your firewall)
  --data      folder for the relay's key (made on first run; keep it to keep the same link)
  --quota-gb  bytes each PC may relay per calendar month, in GB (default: no cap)

On start it prints the relay link to paste into Lemnis on the PC: Server -> Internet Server -> Set up.
It logs only counts, never addresses, ids or content."""

/** The relay's own TLS key: made here on first run, so its link (which pins it) stays the same. */
private fun loadOrCreateKey(file: Path): Pair<PrivateKey, X509Certificate> {
    val password = CharArray(0) // protect the data folder itself
    val alias = "lemnis-relay"
    val store = KeyStore.getInstance("PKCS12")
    if (file.exists()) {
        file.inputStream().use { store.load(it, password) }
        return store.getKey(alias, password) as PrivateKey to store.getCertificate(alias) as X509Certificate
    }
    store.load(null, null)
    val keys = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    val cert = selfSignedCertificate(keys, "Lemnis relay")
    store.setKeyEntry(alias, keys.private, password, arrayOf(cert))
    Files.createDirectories(file.parent)
    file.outputStream().use { store.store(it, password) }
    return keys.private to cert
}

fun main(args: Array<String>) {
    val options = args.toList().chunked(2).associate { it[0] to it.getOrElse(1) { "" } }
    val host = options["--host"]
    if (host.isNullOrBlank() || "--help" in args || options.keys.any { it !in setOf("--host", "--port", "--data", "--quota-gb") }) {
        println(USAGE)
        return
    }
    val port = options["--port"]?.toIntOrNull() ?: DEFAULT_RELAY_PORT
    val dataDir = Path.of(options["--data"] ?: "relay-data")
    val quota = options["--quota-gb"]?.toLongOrNull()?.let { it * 1_000_000_000L }

    val (key, cert) = loadOrCreateKey(dataDir.resolve("relay-key.p12"))
    val link = RelayLink(host.lowercase(), port, fingerprint(cert))
    // The link must parse the way the PC will parse it, or the user would paste something unusable.
    requireNotNull(RelayLink.parse(link.toUri())) { "\"$host\" isn't a usable host name or IP address." }

    val server = RelayServer(
        relayServerContext(identityKeyManagers(key, cert)),
        RelayLimits(monthlyBytesPerId = quota),
        log = { println("${Instant.now()} $it") },
    )
    try {
        server.start(port)
    } catch (e: java.net.BindException) {
        System.err.println("port $port is taken or reserved on this machine; pick another with --port.")
        kotlin.system.exitProcess(1)
    }
    println("lemnis relay listening on port $port")
    println("relay link (paste into Lemnis on your PC: Server -> Internet Server -> Set up):")
    println(link.toUri())
    Runtime.getRuntime().addShutdownHook(Thread { server.stop() })
    while (true) {
        Thread.sleep(600_000)
        println("${Instant.now()} ${server.registeredCount} pcs registered, ${server.activeSessions} sessions open")
    }
}
