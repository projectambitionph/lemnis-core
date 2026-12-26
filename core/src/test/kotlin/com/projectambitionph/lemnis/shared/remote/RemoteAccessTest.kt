package com.projectambitionph.lemnis.shared.remote

import com.projectambitionph.lemnis.shared.pairing.GatewayStatus
import com.projectambitionph.lemnis.shared.pairing.PATH_CHAT
import com.projectambitionph.lemnis.shared.pairing.PATH_PAIR
import com.projectambitionph.lemnis.shared.pairing.PATH_STATUS
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class RemoteAccessTest {

    private val relayLink = RelayLink("relay.example.org", 47830, "a".repeat(64)).toUri()

    @Test
    fun throughTheInternetServerOnlyStatusAndChatAreReachable() {
        assertTrue(remoteAllowed(PATH_STATUS, "GET"))
        assertTrue(remoteAllowed(PATH_CHAT, "POST"))
        // Never pairing, whoever asks.
        assertFalse(remoteAllowed(PATH_PAIR, "POST"))
        assertFalse(remoteAllowed(PATH_STATUS, "POST"))
        assertFalse(remoteAllowed("/lemnis/v1/other", "POST"))
        assertFalse(remoteAllowed("/lemnis/v1/../v1/status", "GET"))
    }

    @Test
    fun awayEndpointsRoundTripInsideTheStatusReply() {
        val away = AwayEndpoints(relayLink, "b".repeat(64), at = 42)
        val status = GatewayStatus(1, "TEST-PC", "qwen3-8b", 5_000, busy = false, away = away)
        assertEquals(away, GatewayStatus.parse(status.toJson())!!.away)
        assertNull(GatewayStatus.parse(GatewayStatus(1, "pc", null, null, false).toJson())!!.away)
    }

    @Test
    fun awayEndpointsNeedAWellFormedLinkAndId() {
        assertNull(AwayEndpoints.parse("""{"relay":"$relayLink","relayId":"not-hex"}"""))
        assertNull(AwayEndpoints.parse("""{"relay":"https://example.com","relayId":"${"b".repeat(64)}"}"""))
        // An older PC's router-door fields are ignored.
        assertNull(AwayEndpoints.parse("""{"port":52001,"ipv6":["2001:db8::5"]}"""))
    }

    @Test
    fun theInternetServerIsTheOnlyAwayPath() {
        assertEquals(
            listOf(AwayCandidate.Relay(RelayLink.parse(relayLink)!!, "b".repeat(64))),
            awayCandidates(AwayEndpoints(relayLink, "b".repeat(64))),
        )
        assertTrue(awayCandidates(null).isEmpty())
    }

    @Test
    fun privateAndCgnatAddressesAreRecognised() {
        assertEquals(AddressKind.CGNAT, classifyAddress("100.64.0.1"))
        assertEquals(AddressKind.GLOBAL, classifyAddress("100.128.0.1"))
        assertEquals(AddressKind.PRIVATE, classifyAddress("192.168.1.1"))
        assertEquals(AddressKind.PRIVATE, classifyAddress("10.0.0.1"))
        assertEquals(AddressKind.PRIVATE, classifyAddress("172.16.5.4"))
        assertEquals(AddressKind.PRIVATE, classifyAddress("fd12::1"))
        assertEquals(AddressKind.OTHER, classifyAddress("127.0.0.1"))
        assertEquals(AddressKind.OTHER, classifyAddress("router.local"))
    }

    @Test
    fun relayLinksParseAndRejectJunk() {
        val link = RelayLink.parse(relayLink)!!
        assertEquals("relay.example.org", link.host)
        assertEquals(link, RelayLink.parse(link.toUri()))
        assertNull(RelayLink.parse("lemnis-relay:v2?host=a.org&port=1&fp=${"a".repeat(64)}"))
        assertNull(RelayLink.parse("lemnis-relay:v1?host=a.org&port=1&fp=short"))
        assertNull(RelayLink.parse("lemnis-relay:v1?host=bad host&port=1&fp=${"a".repeat(64)}"))
        assertNull(RelayLink.parse("lemnis-relay:v1?host=a.org&port=70000&fp=${"a".repeat(64)}"))
    }
}
