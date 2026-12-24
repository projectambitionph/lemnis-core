package com.projectambitionph.lemnis.shared.pairing

import java.security.KeyPairGenerator
import java.security.cert.CertificateException
import java.security.spec.ECGenParameterSpec
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import kotlin.concurrent.thread
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class PairingTest {

    private fun ecKeys() = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    private fun rsaKeys() = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()

    @Test
    fun selfSignedCertificatesAreValidForEcAndRsa() {
        listOf(ecKeys(), rsaKeys()).forEach { keys ->
            val cert = selfSignedCertificate(keys, "lemnis-test")
            cert.verify(keys.public) // its own signature checks out
            cert.checkValidity()
            assertEquals(keys.public, cert.publicKey)
            assertEquals(fingerprint(keys.public), fingerprint(cert))
            assertTrue(cert.subjectX500Principal.name.contains("lemnis-test"))
        }
    }

    @Test
    fun fingerprintsAndCheckCodes() {
        val a = fingerprint(ecKeys().public)
        val b = fingerprint(ecKeys().public)
        assertTrue(Regex("[0-9a-f]{64}").matches(a))
        assertNotEquals(a, b)
        val code = checkCode(a, b)
        assertTrue(Regex("\\d{6}").matches(code))
        assertEquals(code, checkCode(a, b))
        assertNotEquals(code, checkCode(b, a)) // order matters: desktop first, then phone
        assertEquals(16, advertisedId(a).length)
        assertTrue(Regex("[0-9a-f]{32}").matches(newPairingCode()))
        assertTrue(sameSecret("abc", "abc"))
        assertFalse(sameSecret("abc", "abd"))
    }

    @Test
    fun trustManagerAcceptsOnlyPinnedKeysUnlessPairingIsOpen() {
        val known = selfSignedCertificate(ecKeys(), "known")
        val stranger = selfSignedCertificate(ecKeys(), "stranger")
        var pairingOpen = false
        val trust = PinnedTrustManager(pinned = { setOf(fingerprint(known)) }, acceptUnknown = { pairingOpen })
        trust.checkClientTrusted(arrayOf(known), "ECDHE_ECDSA")
        assertThrows(CertificateException::class.java) { trust.checkClientTrusted(arrayOf(stranger), "ECDHE_ECDSA") }
        assertThrows(CertificateException::class.java) { trust.checkServerTrusted(emptyArray(), "ECDHE_ECDSA") }
        pairingOpen = true
        trust.checkClientTrusted(arrayOf(stranger), "ECDHE_ECDSA")
    }

    @Test
    fun pairingLinksRoundTripAndRejectAnythingOdd() {
        val fp = "a".repeat(64)
        val link = PairingLink("pc-1", fp, listOf("192.168.1.20", "fe80::1"), 47820, "b".repeat(32))
        assertEquals(link, PairingLink.parse(link.toUri()))
        assertNull(PairingLink.parse(link.toUri().replace("lemnis-pair:v1", "lemnis-pair:v2")))
        assertNull(PairingLink.parse(link.copy(fingerprint = "xyz").toUri()))
        assertNull(PairingLink.parse(link.copy(code = "short").toUri()))
        assertNull(PairingLink.parse(link.copy(port = 70000).toUri()))
        // Host names are dropped (no DNS lookups from a QR code); with none left, the link is refused.
        assertNull(PairingLink.parse(link.copy(addresses = listOf("evil.example")).toUri()))
        assertEquals(listOf("10.0.0.5"), PairingLink.parse(link.copy(addresses = listOf("evil.example", "10.0.0.5")).toUri())!!.addresses)
        assertNull(PairingLink.parse("https://example.com"))
    }

    @Test
    fun chatRequestsAreRebuiltToTextOnly() {
        val raw = """{"model":"x","stream":false,"tools":[{"type":"function"}],"temperature":0.4,"max_tokens":99999,
            |"messages":[{"role":"system","content":"s"},{"role":"user","content":"hi"}],"grammar":"…"}""".trimMargin()
        val clean = sanitizeChatBody(raw)!!
        assertTrue(clean, clean.contains("\"stream\":true"))
        assertFalse(clean, clean.contains("tools"))
        assertFalse(clean, clean.contains("grammar"))
        assertTrue(clean, clean.contains("\"max_tokens\":4096"))
        assertTrue(clean, clean.contains("\"temperature\":0.4"))
        // Images, unknown roles, tool messages and junk are refused outright.
        assertNull(sanitizeChatBody("""{"messages":[{"role":"user","content":[{"type":"image_url"}]}]}"""))
        assertNull(sanitizeChatBody("""{"messages":[{"role":"tool","content":"x"}]}"""))
        assertNull(sanitizeChatBody("""{"messages":[]}"""))
        assertNull(sanitizeChatBody("not json"))
        assertNull(sanitizeChatBody("""{"messages":[{"role":"user","content":"${"x".repeat(MAX_CHAT_BODY_BYTES)}"}]}"""))
    }

    @Test
    fun theThinkSwitchPassesAndNothingElseOfTheTemplate() {
        val messages = """"messages":[{"role":"user","content":"hi"}]"""
        val off = sanitizeChatBody("""{$messages,"chat_template_kwargs":{"enable_thinking":false,"add_generation_prompt":false}}""")!!
        assertTrue(off, off.contains(""""chat_template_kwargs":{"enable_thinking":false}"""))
        assertFalse(off, off.contains("add_generation_prompt"))
        assertTrue(sanitizeChatBody("""{$messages,"chat_template_kwargs":{"enable_thinking":true}}""")!!.contains(""""enable_thinking":true"""))
        // A string, a missing switch, or no kwargs at all: the model's own default.
        assertFalse(sanitizeChatBody("""{$messages,"chat_template_kwargs":{"enable_thinking":"false"}}""")!!.contains("chat_template_kwargs"))
        assertFalse(sanitizeChatBody("""{$messages,"chat_template_kwargs":{"other":1}}""")!!.contains("chat_template_kwargs"))
        assertFalse(sanitizeChatBody("""{$messages}""")!!.contains("chat_template_kwargs"))
    }

    @Test
    fun statusCarriesContextAndThink() {
        val status = GatewayStatus(1, "pc", "qwen3-8b", 5_000, busy = false, resume = true, contextTokens = 32768, canThink = true)
        assertEquals(status, GatewayStatus.parse(status.toJson()))
        // An older PC says neither; a nonsense size is ignored.
        assertNull(GatewayStatus.parse("""{"v":1,"name":"pc","busy":false}""")!!.contextTokens)
        assertFalse(GatewayStatus.parse("""{"v":1,"name":"pc","busy":false}""")!!.canThink)
        assertNull(GatewayStatus.parse("""{"v":1,"name":"pc","busy":false,"contextTokens":5}""")!!.contextTokens)
    }

    @Test
    fun statusCarriesRamAndModelsForTheServerPage() {
        val status = GatewayStatus(
            1, "pc", "Qwen3-32B", 5_000, busy = false,
            ram = PcRam(27L shl 30, 32L shl 30),
            models = listOf(PcModel("Qwen3-32B", 19L shl 30), PcModel("Gemma 4 31B", 19L shl 30)),
        )
        assertEquals(status, GatewayStatus.parse(status.toJson()))
        // An older PC says neither.
        val old = GatewayStatus.parse("""{"v":1,"name":"pc","busy":false}""")!!
        assertNull(old.ram)
        assertEquals(emptyList<PcModel>(), old.models)
        // Nonsense is dropped: RAM with no total, a model with no name or a negative size; control characters go.
        val odd = GatewayStatus.parse(
            """{"v":1,"name":"pc","busy":false,"ram":{"used":5},"models":[{"name":"","bytes":1},{"name":"a","bytes":-1},{"name":"b\nc","bytes":2},"x"]}""",
        )!!
        assertNull(odd.ram)
        assertEquals(listOf(PcModel("bc", 2)), odd.models)
        // At most MAX_STATUS_MODELS, either way.
        val many = GatewayStatus(1, "pc", null, null, busy = false, models = List(100) { PcModel("m$it", 1) })
        assertEquals(MAX_STATUS_MODELS, GatewayStatus.parse(many.toJson())!!.models.size)
    }

    @Test
    fun messagesParseAndNamesAreCleaned() {
        val status = GatewayStatus(1, "TEST-PC", "qwen3-8b", 5_000_000_000, busy = false)
        assertEquals(status, GatewayStatus.parse(status.toJson()))
        assertEquals(PairRequest("c".repeat(32), "Test phone"), PairRequest.parse(PairRequest("C".repeat(32), "Test phone\n").toJson()))
        assertNull(PairRequest.parse("""{"code":"nope","name":"x"}"""))
        assertEquals(PairResponse(true, "TEST-PC"), PairResponse.parse(PairResponse(true, "TEST-PC").toJson()))
        assertEquals("unnamed device", cleanDeviceName("  "))
    }

    @Test
    fun autoRoutingPrefersABiggerIdlePc() {
        val pc = GatewayStatus(1, "pc", "m", modelBytes = 5_000, busy = false)
        assertTrue(preferRemote(pc, localModelBytes = 2_000))
        assertTrue(preferRemote(pc, localModelBytes = null))
        assertFalse(preferRemote(pc, localModelBytes = 9_000))
        assertFalse(preferRemote(pc.copy(busy = true), 2_000))
        assertFalse(preferRemote(pc.copy(modelBytes = null), 2_000))
        assertFalse(preferRemote(pc.copy(version = 2), 2_000))
        assertFalse(preferRemote(null, 2_000))
    }

    @Test
    fun cipherPolicyKeepsOnlyForwardSecretAead() {
        assertTrue(isAllowedCipherSuite("TLS_AES_128_GCM_SHA256"))
        assertTrue(isAllowedCipherSuite("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"))
        assertTrue(isAllowedCipherSuite("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"))
        assertFalse(isAllowedCipherSuite("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"))
        assertFalse(isAllowedCipherSuite("TLS_RSA_WITH_AES_128_GCM_SHA256")) // no forward secrecy
    }

    /** A real TLS handshake in this JVM: pinned peers connect; an unpinned one is refused, both ways. */
    @Test
    fun mutualPinningWorksOverRealTls() {
        val pcKeys = rsaKeys() // the desktop's Windows-store key is RSA (§4.3)
        val pcCert = selfSignedCertificate(pcKeys, "pc")
        val phoneKeys = ecKeys()
        val phoneCert = selfSignedCertificate(phoneKeys, "phone")
        val strangerKeys = ecKeys()
        val strangerCert = selfSignedCertificate(strangerKeys, "stranger")

        val serverCtx = pairedSslContext(identityKeyManagers(pcKeys.private, pcCert), PinnedTrustManager({ setOf(fingerprint(phoneCert)) }))
        val server = serverCtx.serverSocketFactory.createServerSocket(0) as SSLServerSocket
        server.needClientAuth = true
        server.enabledProtocols = server.supportedProtocols.filter { it == "TLSv1.3" || it == "TLSv1.2" }.toTypedArray()
        thread(isDaemon = true) {
            repeat(3) {
                runCatching {
                    (server.accept() as SSLSocket).use { s ->
                        s.startHandshake()
                        s.outputStream.write(1)
                    }
                }
            }
        }

        fun connect(keys: java.security.KeyPair, cert: java.security.cert.X509Certificate, pin: String): Boolean = runCatching {
            val ctx = pairedSslContext(identityKeyManagers(keys.private, cert), PinnedTrustManager({ setOf(pin) }))
            (RestrictedSocketFactory(ctx.socketFactory).createSocket("127.0.0.1", server.localPort) as SSLSocket).use { s ->
                s.startHandshake()
                assertNotNull(s.session.protocol)
                s.inputStream.read() == 1
            }
        }.getOrDefault(false)

        assertTrue("paired phone should connect", connect(phoneKeys, phoneCert, fingerprint(pcCert)))
        assertFalse("unpaired device must be refused", connect(strangerKeys, strangerCert, fingerprint(pcCert)))
        assertFalse("phone must refuse a server with the wrong key", connect(phoneKeys, phoneCert, fingerprint(strangerCert)))
        server.close()
    }
}
