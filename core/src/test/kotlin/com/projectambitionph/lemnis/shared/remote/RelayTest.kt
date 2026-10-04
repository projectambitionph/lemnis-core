package com.projectambitionph.lemnis.shared.remote

import com.projectambitionph.lemnis.shared.pairing.PinnedTrustManager
import com.projectambitionph.lemnis.shared.pairing.RestrictedSocketFactory
import com.projectambitionph.lemnis.shared.pairing.fingerprint
import com.projectambitionph.lemnis.shared.pairing.identityKeyManagers
import com.projectambitionph.lemnis.shared.pairing.pairedSslContext
import com.projectambitionph.lemnis.shared.pairing.selfSignedCertificate
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetAddress
import java.net.Socket
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

class RelayTest {

    private class Identity(val keys: KeyPair = newKey()) {
        val cert = selfSignedCertificate(keys, "test")
        val fp = fingerprint(keys.public)
        fun context(pinned: () -> Set<String>): SSLContext = pairedSslContext(identityKeyManagers(keys.private, cert), PinnedTrustManager(pinned))
    }

    private val relayIdentity = Identity()
    private val pc = Identity()
    private val phone = Identity()
    private val relayKey = newKey()

    private lateinit var relay: RelayServer
    private lateinit var link: RelayLink
    private lateinit var pcServer: SSLServerSocket
    private var host: RelayHost? = null

    @Before
    fun setUp() {
        relay = RelayServer(relayServerContext(identityKeyManagers(relayIdentity.keys.private, relayIdentity.cert)), RelayLimits(sessionsPerId = 2))
        val port = relay.start(0, "127.0.0.1")
        link = RelayLink("127.0.0.1", port, relayIdentity.fp)

        // The PC's remote listener, stood in for by an echo server with the same mutual, pinned TLS.
        pcServer = pc.context { setOf(phone.fp) }.serverSocketFactory.createServerSocket(0, 8, InetAddress.getLoopbackAddress()) as SSLServerSocket
        pcServer.needClientAuth = true
        Thread {
            while (true) {
                val s = runCatching { pcServer.accept() as SSLSocket }.getOrNull() ?: break
                Thread {
                    runCatching {
                        val line = s.inputStream.bufferedReader().readLine()
                        s.outputStream.write((line.uppercase() + "\n").toByteArray())
                        s.outputStream.flush()
                    }
                    runCatching { s.close() }
                }.start()
            }
        }.apply { isDaemon = true }.start()
    }

    @After
    fun tearDown() {
        host?.stop()
        relay.stop()
        pcServer.close()
    }

    private fun startHost(): String {
        val registered = CountDownLatch(1)
        host = RelayHost(link, relayKey, openLocal = { Socket(InetAddress.getLoopbackAddress(), pcServer.localPort) }, onState = {
            if (it is RelayHostState.Registered) registered.countDown()
        }).start()
        assertTrue("PC registered with the relay", registered.await(10, TimeUnit.SECONDS))
        return relayId(relayKey)
    }

    /** The phone's side: inner TLS pinned to the PC, through the loopback forwarder. */
    private fun ask(forwarder: RelayForwarder, who: Identity = phone, text: String = "hello from away"): String {
        val plain = Socket(InetAddress.getLoopbackAddress(), forwarder.port)
        val tls = RestrictedSocketFactory(who.context { setOf(pc.fp) }.socketFactory).createSocket(plain, "127.0.0.1", forwarder.port, true) as SSLSocket
        tls.soTimeout = 10_000
        tls.use {
            it.outputStream.write("$text\n".toByteArray())
            it.outputStream.flush()
            return it.inputStream.bufferedReader().readLine()
        }
    }

    @Test
    fun phoneReachesThePcThroughTheRelayWithEndToEndTls() {
        val id = startHost()
        val forwarder = RelayForwarder(link, id)
        try {
            assertEquals("HELLO FROM AWAY", ask(forwarder))
            // A second session works too (each phone connection is its own relay session).
            assertEquals("AGAIN", ask(forwarder, text = "again"))
        } finally {
            forwarder.close()
        }
    }

    @Test
    fun anUnpairedDeviceGetsThroughTheRelayButNotThroughThePcsTls() {
        val id = startHost()
        val forwarder = RelayForwarder(link, id)
        try {
            ask(forwarder, who = Identity())
            fail("an unpinned key must not complete the handshake")
        } catch (_: Exception) {
            // Refused by the PC's pinned TLS: the relay can't let anyone in.
        } finally {
            forwarder.close()
        }
    }

    @Test
    fun aPcThatIsNotRegisteredIsOffline() {
        try {
            relayDial(link, "c".repeat(64))
            fail("expected a refusal")
        } catch (e: RelayRefused) {
            assertEquals("offline", e.reason)
        }
    }

    @Test
    fun theRelayMustPresentThePinnedKey() {
        val wrong = link.copy(fingerprint = "d".repeat(64))
        try {
            relayDial(wrong, "c".repeat(64))
            fail("a relay with another key must be refused")
        } catch (e: RelayRefused) {
            fail("refused by the relay instead of by pinning")
        } catch (_: Exception) {
            // TLS failed: the client never spoke to a relay it doesn't pin.
        }
    }

    @Test
    fun registeringWithAnotherKeysSignatureFails() {
        val socket = relayClientContext(link).socketFactory.createSocket("127.0.0.1", link.port) as SSLSocket
        socket.use {
            val input = DataInputStream(it.inputStream)
            val output = DataOutputStream(it.outputStream)
            writeFrame(output, buildJsonObject { put("t", "hello"); put("v", RELAY_PROTOCOL_VERSION); put("role", "host") })
            val nonce = readFrame(input)!!["nonce"].toString().trim('"')
            val other = newKey()
            writeFrame(
                output,
                buildJsonObject {
                    put("t", "register")
                    // The victim's public key, signed by someone else's private key.
                    put("key", java.util.Base64.getEncoder().encodeToString(relayKey.public.encoded))
                    put("sig", signRelayChallenge(other, nonce))
                },
            )
            val reply = readFrame(input)!!
            assertEquals("\"error\"", reply["t"].toString())
        }
        assertEquals(0, relay.registeredCount)
    }

    @Test
    fun registrationSignaturesVerify() {
        val nonce = "ab".repeat(32)
        val sig = signRelayChallenge(relayKey, nonce)
        val key = java.util.Base64.getEncoder().encodeToString(relayKey.public.encoded)
        assertEquals(relayId(relayKey), verifyRelayRegistration(key, sig, nonce))
        assertNull(verifyRelayRegistration(key, sig, "cd".repeat(32)))
        assertNull(verifyRelayRegistration("not base64!", sig, nonce))
    }

    @Test
    fun sessionsPerPcAreCapped() {
        val id = startHost()
        // Hold two sessions open (the PC side accepts and waits), then a third is refused.
        val held = (1..2).map { relayDial(link, id) }
        try {
            relayDial(link, id)
            fail("third session should be refused")
        } catch (e: RelayRefused) {
            assertEquals("busy", e.reason)
        } finally {
            held.forEach { it.close() }
        }
        assertNotNull(host)
    }

    private companion object {
        fun newKey(): KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    }
}
